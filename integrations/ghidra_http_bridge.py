"""Minimal Ghidra HTTP bridge for IDA-AI.

Run inside Ghidra's Jython environment after opening a program:
    ghidraRun -postScript integrations/ghidra_http_bridge.py

This script intentionally implements the small common tool surface used by
ida_ai.disasm.GhidraAdapter. It can be expanded with more Ghidra APIs over time.
"""

import json
from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer

HOST = "127.0.0.1"
PORT = 13371


def _addr(value):
    if isinstance(value, basestring):
        value = int(value, 16) if value.startswith("0x") else int(value)
    return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value)


def tool_list_functions(params):
    filt = (params.get("filter") or "").lower()
    funcs = []
    fm = currentProgram.getFunctionManager()
    for f in fm.getFunctions(True):
        name = f.getName()
        if filt and filt not in name.lower():
            continue
        funcs.append({"ea": int(str(f.getEntryPoint()), 16), "name": name, "size": int(f.getBody().getNumAddresses())})
    return funcs


def tool_func_info(params):
    f = currentProgram.getFunctionManager().getFunctionAt(_addr(params["ea"]))
    if not f:
        return {"error": "function not found"}
    return {
        "ea": int(str(f.getEntryPoint()), 16),
        "name": f.getName(),
        "size": int(f.getBody().getNumAddresses()),
        "type": str(f.getSignature()),
    }


def tool_decompile(params):
    try:
        from ghidra.app.decompiler import DecompInterface
        ifc = DecompInterface()
        ifc.openProgram(currentProgram)
        f = currentProgram.getFunctionManager().getFunctionAt(_addr(params["ea"]))
        if not f:
            return "ERROR: function not found"
        res = ifc.decompileFunction(f, 30, monitor)
        return str(res.getDecompiledFunction().getC()) if res.decompileCompleted() else res.getErrorMessage()
    except Exception as e:
        return "ERROR: %s" % e


def tool_xrefs_to(params):
    refs = []
    for r in getReferencesTo(_addr(params["ea"])):
        refs.append({"from": int(str(r.getFromAddress()), 16), "type": str(r.getReferenceType())})
    return refs


def tool_xrefs_from(params):
    refs = []
    rm = currentProgram.getReferenceManager()
    for r in rm.getReferencesFrom(_addr(params["ea"])):
        refs.append({"to": int(str(r.getToAddress()), 16), "type": str(r.getReferenceType())})
    return refs


TOOLS = {
    "list_functions": tool_list_functions,
    "func_info": tool_func_info,
    "decompile": tool_decompile,
    "xrefs_to": tool_xrefs_to,
    "xrefs_from": tool_xrefs_from,
}


class Handler(BaseHTTPRequestHandler):
    def _json(self, value, code=200):
        body = json.dumps(value).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/ping":
            self._json({"ok": True, "backend": "ghidra"})
        elif self.path == "/info":
            self._json({"backend": "ghidra", "program": currentProgram.getName()})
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


print("IDA-AI Ghidra bridge listening on %s:%d" % (HOST, PORT))
HTTPServer((HOST, PORT), Handler).serve_forever()
