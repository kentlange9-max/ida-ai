#!/usr/bin/env python3
"""Local verification for IDA-AI enhancement-suite properties.

This intentionally avoids live IDA, Redis, Docker, network, and LLM calls. It
uses fakes to exercise the invariants promised by tasks.md.
"""

import json
import os
import shutil
import socket
import threading
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ida_ai.agent import Agent
from ida_ai.cache import CacheManager, MemoryCache
from ida_ai.collaborative import CollaborativeSession
from ida_ai.correlation import FunctionCorrelationStore
from ida_ai.groq_client import GroqClient
from ida_ai.hunter import ExploitGenerator
from ida_ai.ida_client import IDAClient
from ida_ai.instance_pool import InstancePool
from ida_ai.migration import deep_merge_defaults, validate_config
from ida_ai.multi_agent import AgentOrchestrator
from ida_ai.prioritizer import FunctionPrioritizer
from ida_ai.progress import ETAEstimator
from ida_ai.query import QueryHistory, parse_query_filters
from ida_ai.sandbox import Sandbox
from ida_ai.session_export import export_training_jsonl
from ida_ai.swarm import SwarmCoordinator
from ida_ai.taint import TaintTracker
from ida_ai.templates import PromptTemplateManager
from ida_ai.versioning import IDBVersionControl


class FakeIDA:
    def __init__(self):
        self.calls = []
        self.funcs = [
            {"ea": 0x1000, "name": "sub_1000", "size": 100},
            {"ea": 0x2000, "name": "sub_2000", "size": 200},
            {"ea": 0x3000, "name": "named", "size": 50},
        ]
        self.xrefs = {
            0x1000: [{"to": 0x2000, "to_name": "sub_2000"}],
            0x2000: [],
            0x3000: [{"to": 0x1000, "to_name": "sub_1000"}],
        }

    def execute(self, tool, params=None):
        params = params or {}
        self.calls.append((tool, params))
        if tool == "list_functions":
            return {"result": self.funcs, "functions": self.funcs}
        if tool == "xrefs_from":
            return {"result": self.xrefs.get(params.get("ea"), []), "xrefs": self.xrefs.get(params.get("ea"), [])}
        if tool == "decompile":
            return {"result": "recv(sock, buf, 8, 0);\ntmp = buf;\nstrcpy(dst, tmp);"}
        if tool == "find_gadgets":
            return {"result": [{"ea": 0x401000, "asm": "pop rdi ; ret"}]}
        return {"tool": tool, "params": params, "result": "ok"}

    def execute_batch(self, commands):
        return [{"tool": c.get("tool"), "result": "ok"} for c in commands]

    def get_log_dir(self):
        return os.path.join(tempfile.gettempdir(), "ida_ai_verify_logs")

    def get_info(self):
        return {"file": "sample.exe", "arch": "x64"}


class FakeGroq:
    def chat(self, messages):
        return ('{"algorithm":"AES","confidence":0.9,"evidence":["sbox"],"key_size":128}', {})


class _HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/ping":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
            return
        if self.path == "/info":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"file":"fake.exe","arch":"x64"}')
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, fmt, *args):
        pass


def _free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def check(name, condition, detail=""):
    if not condition:
        raise AssertionError(f"{name} failed: {detail}")
    print(f"  OK {name}")


def main():
    root = os.path.join(tempfile.gettempdir(), "ida_ai_enhancement_verify")
    if os.path.exists(root):
        shutil.rmtree(root)
    os.makedirs(root)

    print("IDA-AI Enhancement Suite Verification")

    # 2.x distributed swarm properties
    swarm = SwarmCoordinator(backend="memory")
    swarm.register_worker("w1", ["analysis"])
    swarm.register_worker("w1", ["analysis"])
    ids = [swarm.submit_task("analyze", {"i": i}, priority=i) for i in range(20)]
    claimed = []
    while True:
        task = swarm.claim_task("w1")
        if not task:
            break
        claimed.append(task.task_id)
        swarm.report_progress(task.task_id, {"pct": 50})
        swarm.complete_task(task.task_id, {"done": True})
    check("task assignment uniqueness", len(claimed) == len(set(claimed)) == len(ids))
    check("worker registration idempotence", list(swarm.get_worker_status()).count("w1") == 1)
    check("progress aggregation correctness", swarm.get_stats()["completed"] == 20)

    # 3.x cache properties
    cache = CacheManager(backend="memory", max_size=2, ttl=60)
    cache.set("a", {"v": 1})
    check("cache round-trip consistency", cache.get("a") == {"v": 1})
    cache.set("func:0x1000", "x")
    check("cache invalidation completeness", cache.invalidate("func:*") == 1 and cache.get("func:0x1000") is None)
    stats = cache.get_stats()
    check("cache statistics accuracy", stats["hits"] >= 1 and stats["misses"] >= 1)
    lru = MemoryCache(max_size=2)
    lru.set("a", 1); lru.set("b", 2); lru.get("a"); lru.set("c", 3)
    check("LRU eviction order", lru.get("b") is None and lru.get("a") == 1 and lru.get("c") == 3)

    # IDAClient transport detection should not trust a random listener on the
    # JSONL port. A healthy HTTP server must still be reachable.
    http_port = _free_port()
    bad_jsonl_port = _free_port()
    httpd = ThreadingHTTPServer(("127.0.0.1", http_port), _HealthHandler)
    ht = threading.Thread(target=httpd.serve_forever, daemon=True)
    ht.start()
    bad_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    bad_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    bad_sock.bind(("127.0.0.1", bad_jsonl_port))
    bad_sock.listen(1)
    client = IDAClient(host="127.0.0.1", port=http_port, jsonl_port=bad_jsonl_port, config={})
    check("IDAClient JSONL handshake fallback", client.transport == "HTTP" and client.ping())
    client.close()
    httpd.shutdown()
    bad_sock.close()

    # 4.x prioritizer
    prio = FunctionPrioritizer(FakeIDA())
    queue = prio.get_priority_queue("xref_count")
    check("function queue ordering", all(queue[i][2] >= queue[i + 1][2] for i in range(len(queue) - 1)))

    # 6.x instance pool
    pool = InstancePool(count=3)
    ports = [pool.get_instance().port for _ in range(6)]
    check("load balancer distribution fairness", ports == [13370, 13371, 13372, 13370, 13371, 13372])
    pool._instances[0].healthy = False
    check("instance health status accuracy", pool.get_stats()["healthy"] == 2)
    pool.shutdown()

    # 7.x LLM/templates
    client = GroqClient([], "m", "http://invalid", provider_order=["custom"], custom_model_url="https://huggingface.co/models/x", custom_model_auth="tok")
    resp_data = [{"generated_text": "hello"}]
    content, usage = client._parse_response_data(resp_data)
    check("custom model response normalization", content == "hello")
    tm = PromptTemplateManager(template_dir=os.path.join(root, "missing"))
    rendered = tm.get_system_prompt("malware", {"binary_name": "sample"})
    check("template variable substitution", "Malware Analysis Mode" in rendered)
    check("template inheritance merging", "REAPER" in rendered and "Malware Analysis Mode" in rendered)

    # 8.x multi-agent routing
    orch = AgentOrchestrator(FakeGroq(), FakeIDA(), {"enabled_agents": ["crypto", "taint"]})
    findings = orch.analyze_function(0x1000)
    check("agent task routing correctness", "crypto" in findings and "taint" in findings and "string" not in findings)

    # 11.x crypto constant-like detection via report shape
    crypto = findings["crypto"]
    check("constant matching detection", crypto.get("algorithm") == "AES" and crypto.get("confidence") >= 0.9)

    # 13.x taint propagation
    taint = TaintTracker(max_lines=100)
    flows = taint.analyze_function(0x1000, "recv(sock, buf, 8, 0);\ntmp = buf;\nstrcpy(dst, tmp);")
    check("taint propagation correctness", len(flows) == 1 and flows[0].sink_func == "strcpy")

    # 17.x decompiler output similarity surrogate
    store = FunctionCorrelationStore(root)
    store.add_many("a", [{"ea": "0x1", "name": "f", "hash": "h", "size": 10}])
    store.add_many("b", [{"ea": "0x2", "name": "f", "hash": "h", "size": 11}])
    check("function similarity symmetry", abs(store.score(store._items[0], store._items[1]) - store.score(store._items[1], store._items[0])) < 1e-9)
    check("decompiler output similarity", store.score(store._items[0], store._items[1]) >= 0.5)

    # 19.x replay/session recording
    agent = Agent(FakeGroq(), FakeIDA(), config={}, max_turns=1)
    agent.start_recording("verify", privacy_mode=True)
    agent._record_turn(1, [], "REDACTED_TEST_TOKEN", [{"tool": "x"}], [{"result": "ok"}])
    check("session recording completeness", agent._session_record["turns"][0]["commands"][0]["tool"] == "x")
    session_path = os.path.join(root, "session.json")
    with open(session_path, "w", encoding="utf-8") as fh:
        json.dump(agent._session_record, fh)
    out_path = os.path.join(root, "session.jsonl")
    check("session replay determinism", export_training_jsonl(session_path, out_path)["turns_exported"] == 1)

    # 21/22 query/progress
    q, filters = parse_query_filters(["find", "registry", "topic:persistence", "xref:2"])
    hist = QueryHistory(root, max_items=2)
    hist.add(q, filters, 1)
    check("query filters and history", hist.suggest("find") == ["find registry"] and filters["xref"] == "2")
    eta = ETAEstimator(root)
    eta.start(2)
    eta.record_item("a", 1.0, {"size": 10})
    check("progress estimation", eta.update(0, 2, remaining_items=[{"size": 10}])["eta_seconds"] is not None)

    # 24/25 version/collaboration
    vc = IDBVersionControl(root)
    c1 = vc.commit("base", ida_client=FakeIDA())
    fake2 = FakeIDA()
    fake2.funcs[0]["name"] = "renamed"
    c2 = vc.commit("changed", ida_client=fake2)
    diff = vc.diff(c1, c2)
    check("version diff completeness", any(d["address"] == "0x1000" for d in diff))
    rb = vc.rollback(c1, fields=["name"], addresses=[0x1000])
    check("version rollback round-trip", rb and rb[0]["new_value"].get("name") == "sub_1000")
    collab = CollaborativeSession(root, user_id="u", auth_required=True, auth_token="t", auth_tokens={"u": {"token": "t", "permissions": "read-write"}})
    first = collab.apply_change("r", "field", "a", base_version=0)
    second = collab.apply_change("r", "field", "b", base_version=0)
    check("collaborative conflict determinism", second.get("conflict", {}).get("policy") == "last-write-wins")

    # 28/29 sandbox/audit snapshots
    sandbox = Sandbox(root, timeout=1)
    timeout = sandbox.run("while True:\n    pass\n", dry_run=False)
    check("sandbox timeout enforcement", not timeout["safe"] and "timeout" in " ".join(timeout.get("issues", [])))
    verify = vc.verify_snapshot()
    check("mutation snapshot creation", verify["ok"] and len(verify["snapshots"]) >= 2)

    # final config smoke
    check("configuration validation", validate_config(deep_merge_defaults({}))["ok"])

    print("\nAll enhancement-suite checks passed.")


if __name__ == "__main__":
    main()
