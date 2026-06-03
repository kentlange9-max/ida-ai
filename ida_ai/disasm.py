import json
import requests

from .base import DisassemblerAdapter


# ═══ IDA ADAPTER ═══

class IDAAdapter(DisassemblerAdapter):
    def __init__(self, host="127.0.0.1", port=13370):
        from .ida_client import IDAClient
        self.name = "ida"
        self.host = host
        self.port = port
        self._client = IDAClient(host, port)

    def decompile(self, address):
        result = self._client.execute("decompile", {"ea": address})
        return result.get("result", "") if isinstance(result, dict) else ""

    def get_xrefs_to(self, address):
        result = self._client.execute("xrefs_to", {"ea": address})
        return result.get("result", []) if isinstance(result, dict) else []

    def get_xrefs_from(self, address):
        result = self._client.execute("xrefs_from", {"ea": address})
        return result.get("result", []) if isinstance(result, dict) else []

    def rename_function(self, address, name):
        result = self._client.execute("rename_function", {"ea": address, "name": name})
        return result.get("result") if isinstance(result, dict) else None

    def set_function_type(self, address, type_string):
        result = self._client.execute("set_func_type", {"ea": address, "type_str": type_string})
        return result.get("result") if isinstance(result, dict) else None

    def get_function_info(self, address):
        result = self._client.execute("func_info", {"ea": address})
        return result.get("result", {}) if isinstance(result, dict) else {}

    def list_functions(self, filter_pattern=None):
        params = {}
        if filter_pattern:
            params["filter"] = filter_pattern
        result = self._client.execute("list_functions", params)
        return result.get("result", []) if isinstance(result, dict) else []

    def get_strings(self, address):
        result = self._client.execute("strings_in_func", {"ea": address})
        return result.get("result", []) if isinstance(result, dict) else []

    def add_comment(self, address, comment):
        result = self._client.execute("add_comment", {"ea": address, "comment": comment})
        return result.get("result") if isinstance(result, dict) else None

    def get_info(self):
        return self._client.get_info()

    def ping(self):
        return self._client.ping()


# ═══ GHIDRA ADAPTER ═══

class GhidraAdapter(DisassemblerAdapter):
    def __init__(self, host="127.0.0.1", port=13371):
        self.name = "ghidra"
        self.host = host
        self.port = port
        self.base_url = f"http://{host}:{port}"

    def _call(self, tool, params):
        try:
            resp = requests.post(
                f"{self.base_url}/exec",
                json={"tool": tool, "params": params},
                timeout=30,
            )
            return resp.json()
        except Exception as e:
            return {"error": str(e)}

    def decompile(self, address):
        result = self._call("decompile", {"ea": address})
        return result.get("result", "")

    def get_xrefs_to(self, address):
        result = self._call("xrefs_to", {"ea": address})
        return result.get("result", [])

    def get_xrefs_from(self, address):
        result = self._call("xrefs_from", {"ea": address})
        return result.get("result", [])

    def rename_function(self, address, name):
        result = self._call("rename_function", {"ea": address, "name": name})
        return result.get("result")

    def set_function_type(self, address, type_string):
        result = self._call("set_func_type", {"ea": address, "type_str": type_string})
        return result.get("result")

    def get_function_info(self, address):
        result = self._call("func_info", {"ea": address})
        return result.get("result", {})

    def list_functions(self, filter_pattern=None):
        params = {}
        if filter_pattern:
            params["filter"] = filter_pattern
        result = self._call("list_functions", params)
        return result.get("result", [])

    def get_strings(self, address):
        result = self._call("strings_in_func", {"ea": address})
        return result.get("result", [])

    def add_comment(self, address, comment):
        result = self._call("add_comment", {"ea": address, "comment": comment})
        return result.get("result")

    def get_info(self):
        try:
            resp = requests.get(f"{self.base_url}/info", timeout=10)
            return resp.json()
        except Exception as e:
            return {"error": str(e)}

    def ping(self):
        try:
            resp = requests.get(f"{self.base_url}/ping", timeout=5)
            return resp.status_code == 200
        except Exception:
            return False


# ═══ BINARY NINJA ADAPTER ═══

class BinjaAdapter(DisassemblerAdapter):
    def __init__(self, host="127.0.0.1", port=13372):
        self.name = "binja"
        self.host = host
        self.port = port
        self.base_url = f"http://{host}:{port}"

    def _call(self, tool, params):
        try:
            resp = requests.post(
                f"{self.base_url}/exec",
                json={"tool": tool, "params": params},
                timeout=30,
            )
            return resp.json()
        except Exception as e:
            return {"error": str(e)}

    def decompile(self, address):
        # Binary Ninja uses HLIL as pseudocode equivalent
        result = self._call("get_hlil", {"ea": address})
        return result.get("result", "")

    def get_xrefs_to(self, address):
        result = self._call("xrefs_to", {"ea": address})
        return result.get("result", [])

    def get_xrefs_from(self, address):
        result = self._call("xrefs_from", {"ea": address})
        return result.get("result", [])

    def rename_function(self, address, name):
        result = self._call("rename_function", {"ea": address, "name": name})
        return result.get("result")

    def set_function_type(self, address, type_string):
        result = self._call("set_func_type", {"ea": address, "type_str": type_string})
        return result.get("result")

    def get_function_info(self, address):
        result = self._call("func_info", {"ea": address})
        return result.get("result", {})

    def list_functions(self, filter_pattern=None):
        params = {}
        if filter_pattern:
            params["filter"] = filter_pattern
        result = self._call("list_functions", params)
        return result.get("result", [])

    def get_strings(self, address):
        result = self._call("strings_in_func", {"ea": address})
        return result.get("result", [])

    def add_comment(self, address, comment):
        result = self._call("add_comment", {"ea": address, "comment": comment})
        return result.get("result")

    def get_info(self):
        try:
            resp = requests.get(f"{self.base_url}/info", timeout=10)
            return resp.json()
        except Exception as e:
            return {"error": str(e)}

    def ping(self):
        try:
            resp = requests.get(f"{self.base_url}/ping", timeout=5)
            return resp.status_code == 200
        except Exception:
            return False


# ═══ FACTORY ═══

class DisassemblerFactory:
    @staticmethod
    def create(disasm_type="ida", host="127.0.0.1", port=None):
        disasm_type = (disasm_type or "ida").lower()
        if disasm_type == "ida":
            return IDAAdapter(host, port or 13370)
        elif disasm_type == "ghidra":
            return GhidraAdapter(host, port or 13371)
        elif disasm_type == "binja":
            return BinjaAdapter(host, port or 13372)
        raise ValueError(f"Unknown disassembler type: {disasm_type}")

    @staticmethod
    def from_config(config):
        disasm = config.get("disassembler", "ida")
        if disasm == "auto" or config.get("disassembler_auto_detect"):
            detected = DisassemblerFactory.detect_available(config)
            if detected:
                return detected
        endpoints = {
            "ida": (config.get("ida_server_host", "127.0.0.1"), config.get("ida_server_port", 13370)),
            "ghidra": (config.get("ghidra_server_host", "127.0.0.1"), config.get("ghidra_server_port", 13371)),
            "binja": (config.get("binja_server_host", "127.0.0.1"), config.get("binja_server_port", 13372)),
        }
        host, port = endpoints.get(disasm, endpoints["ida"])
        return DisassemblerFactory.create(disasm, host, port)

    @staticmethod
    def detect_available(config):
        order = config.get("disassembler_order", ["ida", "ghidra", "binja"])
        endpoints = {
            "ida": (config.get("ida_server_host", "127.0.0.1"), config.get("ida_server_port", 13370)),
            "ghidra": (config.get("ghidra_server_host", "127.0.0.1"), config.get("ghidra_server_port", 13371)),
            "binja": (config.get("binja_server_host", "127.0.0.1"), config.get("binja_server_port", 13372)),
        }
        for name in order:
            if name not in endpoints:
                continue
            host, port = endpoints[name]
            try:
                adapter = DisassemblerFactory.create(name, host, port)
                if adapter.ping():
                    return adapter
            except Exception:
                pass
        return None
