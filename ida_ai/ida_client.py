"""IDA-AI Client — Persistent JSONL connection with HTTP fallback."""

import requests
import json
import socket
import threading
import time

READ_ONLY_TOOLS = {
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
    "get_function_context",
    "get_vtable_info",
    "get_bytes",
    "find_gadgets",
    "search_knowledge",
    "search_session",
    "get_func_xrefs_batch",
    "detect_serialization",
    "extract_proto_fields",
    "scan_rtti",
    "reconstruct_class",
    "get_func_hash",
    "export_func_hashes",
    "detect_crypto",
    "match_crypto_constants",
    "detect_anti_debug",
    "detect_anti_vm",
    "detect_obfuscation",
    "detect_anti_analysis",
    "generate_crypto_report",
    "find_similar_functions",
    "decompile_fused",
}

MUTATION_TOOLS = {
    "rename_function",
    "rename_local_var",
    "rename_global",
    "set_func_type",
    "set_lvar_type",
    "define_struct",
    "color_function",
    "add_comment",
    "patch_bytes",
}


class IDAClient:
    """Sends tool commands to IDA-AI server. Prefers persistent JSONL pipe, falls back to HTTP."""

    def __init__(self, host="127.0.0.1", port=13370, jsonl_port=13371, config=None, cache_manager=None):
        self.host = host
        self.port = port
        self.jsonl_port = jsonl_port
        self.base = f"http://{host}:{port}"
        self.session = requests.Session()
        self._sock = None
        self._sock_lock = threading.Lock()
        self._sock_file = None
        self._use_jsonl = False
        self._config = config or {}
        self.cache = cache_manager
        self._cache_enabled = False
        self._init_cache()
        self._try_jsonl()

    def _init_cache(self):
        features = self._config.get("features", {})
        self._cache_enabled = bool(features.get("analysis_cache"))
        if not self._cache_enabled or self.cache is not None:
            return
        try:
            from .cache import CacheManager
            from .utils import expand_path
            self.cache = CacheManager(
                backend=self._config.get("cache_backend", "memory"),
                redis_url=self._config.get("cache_redis_url"),
                disk_path=expand_path(self._config.get("cache_disk_path", "~/.ida_ai/cache")),
                max_size=int(self._config.get("cache_max_size", 1000)),
                ttl=int(self._config.get("cache_ttl", 3600)),
            )
        except Exception:
            self.cache = None
            self._cache_enabled = False

    def _cache_key(self, tool, params):
        try:
            body = json.dumps(params or {}, sort_keys=True, default=str)
        except Exception:
            body = str(params)
        return f"tool:{tool}:{body}"

    def _cache_get(self, tool, params):
        if not self._cache_enabled or self.cache is None or tool not in READ_ONLY_TOOLS:
            return None
        return self.cache.get(self._cache_key(tool, params))

    def _cache_set(self, tool, params, result):
        if not self._cache_enabled or self.cache is None or tool not in READ_ONLY_TOOLS:
            return
        self.cache.set(self._cache_key(tool, params), result)

    def _invalidate_after_mutation(self, tool, params):
        if not self._cache_enabled or self.cache is None:
            return
        if tool not in MUTATION_TOOLS and tool not in ("write_document", "write_source", "save_knowledge"):
            return
        try:
            ea = (params or {}).get("ea") or (params or {}).get("func_ea")
            if ea is not None:
                self.cache.invalidate_function(ea)
            else:
                self.cache.invalidate("tool:*")
        except Exception:
            pass

    def cache_stats(self):
        if self.cache is None:
            return {"enabled": False}
        stats = self.cache.get_stats()
        stats["enabled"] = self._cache_enabled
        return stats

    def clear_cache(self):
        if self.cache is not None:
            self.cache.clear()

    def _try_jsonl(self):
        """Attempt to connect via persistent JSONL socket."""
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect((self.host, self.jsonl_port))
            f = s.makefile('rw', buffering=1)
            f.write(json.dumps({"action": "ping"}) + "\n")
            f.flush()
            resp_line = f.readline()
            resp = json.loads(resp_line)
            if resp.get("status") != "ok":
                raise ConnectionError("JSONL handshake failed")
            s.settimeout(300)
            self._sock = s
            self._sock_file = f
            self._use_jsonl = True
        except Exception:
            try:
                if s is not None:
                    s.close()
            except Exception:
                pass
            self._use_jsonl = False

    def _jsonl_call(self, payload):
        """Send a request over the persistent JSONL pipe."""
        with self._sock_lock:
            try:
                line = json.dumps(payload, default=str) + "\n"
                self._sock_file.write(line)
                self._sock_file.flush()
                resp_line = self._sock_file.readline()
                if not resp_line:
                    raise ConnectionError("Server closed connection")
                return json.loads(resp_line)
            except Exception:
                # Reconnect attempt
                self._use_jsonl = False
                try:
                    self._sock.close()
                except Exception:
                    pass
                self._sock = None
                self._try_jsonl()
                raise

    def ping(self):
        """Check if the IDA server is alive."""
        try:
            if self._use_jsonl:
                r = self._jsonl_call({"action": "ping"})
                return r.get("status") == "ok"
            r = self.session.get(f"{self.base}/ping", timeout=5)
            return r.status_code == 200
        except Exception:
            return False

    def execute(self, tool, params=None):
        """Execute a single tool command on the IDA server."""
        params = params or {}
        cached = self._cache_get(tool, params)
        if cached is not None:
            return cached
        payload = {"tool": tool, "params": params or {}}
        if self._use_jsonl:
            try:
                result = self._jsonl_call({"action": "exec", **payload})
                self._cache_set(tool, params, result)
                self._invalidate_after_mutation(tool, params)
                return result
            except Exception:
                pass  # Fall through to HTTP
        r = self.session.post(f"{self.base}/exec", json=payload, timeout=300)
        r.raise_for_status()
        result = r.json()
        self._cache_set(tool, params, result)
        self._invalidate_after_mutation(tool, params)
        return result

    def execute_batch(self, commands):
        """Execute a batch of tool commands."""
        commands = commands or []
        cached_results = []
        missing_commands = []
        missing_positions = []

        if self._cache_enabled and self.cache is not None:
            for idx, c in enumerate(commands):
                tool = c.get("tool", "")
                params = c.get("params", {}) or {}
                cached = self._cache_get(tool, params)
                if cached is not None:
                    cached_results.append((idx, cached))
                else:
                    missing_positions.append(idx)
                    missing_commands.append(c)
        else:
            missing_commands = commands
            missing_positions = list(range(len(commands)))

        if not missing_commands:
            return [r for _, r in sorted(cached_results, key=lambda item: item[0])]

        if self._use_jsonl:
            try:
                result = self._jsonl_call({"action": "exec_batch", "commands": missing_commands})
                return self._merge_batch_results(commands, cached_results, missing_positions, result)
            except Exception:
                pass
        r = self.session.post(f"{self.base}/exec_batch", json=missing_commands, timeout=600)
        r.raise_for_status()
        return self._merge_batch_results(commands, cached_results, missing_positions, r.json())

    def _merge_batch_results(self, commands, cached_results, missing_positions, raw_result):
        if isinstance(raw_result, dict):
            fresh = raw_result.get("results", [])
        else:
            fresh = raw_result or []

        merged = {}
        for idx, result in cached_results:
            merged[idx] = result

        for pos, result in zip(missing_positions, fresh):
            merged[pos] = result
            try:
                c = commands[pos]
                tool = c.get("tool", "")
                params = c.get("params", {}) or {}
                self._cache_set(tool, params, result)
                self._invalidate_after_mutation(tool, params)
            except Exception:
                pass

        return [merged[i] for i in range(len(commands)) if i in merged]

    def get_info(self):
        """Get current IDB information."""
        if self._use_jsonl:
            try:
                return self._jsonl_call({"action": "info"})
            except Exception:
                pass
        r = self.session.get(f"{self.base}/info", timeout=10)
        r.raise_for_status()
        return r.json()

    def get_log_dir(self):
        """Get the log directory path."""
        r = self.session.get(f"{self.base}/log_dir", timeout=5)
        r.raise_for_status()
        return r.json().get("log_dir", "")

    def get_function_context(self, ea):
        """Get comprehensive context for a function."""
        return self.execute("get_function_context", {"ea": ea})

    @property
    def transport(self):
        """Return current transport type."""
        return "JSONL" if self._use_jsonl else "HTTP"

    def close(self):
        """Close persistent connections."""
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
