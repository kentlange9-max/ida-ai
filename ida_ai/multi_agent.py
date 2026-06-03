"""IDA-AI Multi-Agent Orchestration — specialized sub-agents for domain analysis.

AgentOrchestrator coordinates CryptoAgent, StringAgent, ProtocolAgent, and TaintAgent.
Each specialized agent runs its own focused LLM queries against IDA tool output.
"""

import json
import re
import threading

from .base import SpecializedAgent


# ═══ SPECIALIZED SUB-AGENTS ═══

class SpecializedSubAgent(SpecializedAgent):
    """Concrete base for all specialized analysis agents in IDA-AI.

    Inherits from base.SpecializedAgent (which satisfies the ABC contract)
    and adds the convenience _call_llm() method used by all sub-agents.
    """

    SYSTEM_PROMPT = "You are a specialized RE analysis agent."
    TOOL_SUBSET = []  # Allowed tool names for this agent

    def __init__(self, groq_client, ida_client):
        super().__init__(groq_client, ida_client, self.SYSTEM_PROMPT)
        # Alias to match the rest of the codebase (groq_client vs groq)
        self.groq = groq_client
        self.ida = ida_client

    # ── SpecializedAgent ABC contract ────────────────────────────────────

    def get_tool_subset(self):
        return list(self.TOOL_SUBSET)

    def analyze(self, context):
        raise NotImplementedError

    # ── LLM Helper ───────────────────────────────────────────────────────

    def _call_llm(self, user_msg, max_turns=3):
        """Call the LLM with this agent's specialized system prompt.

        Returns the raw response string, or an empty string on failure.
        """
        messages = [
            {"role": "system", "content": self.SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
        ]
        try:
            result, _ = self.groq.chat(messages)
            return result or ""
        except Exception:
            return ""

    def _parse_json_response(self, raw, fallback):
        """Try to extract a JSON object from a raw LLM response string."""
        if not raw:
            return fallback
        try:
            m = re.search(r'\{.*\}', raw, re.DOTALL)
            if m:
                return json.loads(m.group())
        except Exception:
            pass
        return fallback

    def _safe_decompile(self, func_addr):
        """Attempt to decompile a function. Returns pseudocode string or empty string."""
        if not func_addr:
            return ""
        try:
            result = self.ida.execute("decompile", {"ea": func_addr})
            raw = result.get("result", result) if isinstance(result, dict) else result
            return str(raw) if raw else ""
        except Exception:
            return ""


class CryptoAgent(SpecializedSubAgent):
    """Detects cryptographic algorithm implementations in decompiled code."""

    SYSTEM_PROMPT = (
        "You are a cryptography specialist agent for binary reverse engineering. "
        "Your role is to identify cryptographic algorithm implementations in decompiled code. "
        "Look for: S-boxes, round constants, key schedules, initialization vectors. "
        "Common algorithms: AES, RSA, SHA-1/256/512, MD5, DES, 3DES, RC4, ChaCha20, Blowfish. "
        'Respond with JSON: {"algorithm": "name", "confidence": 0.0-1.0, "evidence": [...], "key_size": null}'
    )
    TOOL_SUBSET = ["decompile", "get_bytes", "strings_in_func", "xrefs_from"]

    def analyze(self, context):
        """Analyze a function for crypto patterns.

        Args:
            context: dict with optional keys "address" (int/str) and "decomp" (str).

        Returns:
            dict: {"algorithm": str, "confidence": float, "evidence": list, "key_size": int|None}
        """
        func_addr = context.get("address")
        decomp = context.get("decomp", "") or self._safe_decompile(func_addr)

        fallback = {"algorithm": "unknown", "confidence": 0.0, "evidence": [], "key_size": None}

        if not decomp:
            return fallback

        prompt = f"Analyze this decompiled function for cryptographic patterns:\n\n{decomp[:3000]}"
        raw = self._call_llm(prompt)
        result = self._parse_json_response(raw, fallback)

        # Normalize confidence to float
        try:
            result["confidence"] = float(result.get("confidence", 0.0))
        except (ValueError, TypeError):
            result["confidence"] = 0.0

        return result


class StringAgent(SpecializedSubAgent):
    """Analyzes string obfuscation patterns and encoding in binary functions."""

    SYSTEM_PROMPT = (
        "You are a string analysis specialist for binary reverse engineering. "
        "Identify: base64 encoding, XOR obfuscation, stack strings, encrypted strings, "
        "Unicode vs ASCII patterns. "
        "Detect language hints (C, C++, Go, Rust, .NET) from string patterns. "
        'Respond with JSON: {"obfuscation": "type", "encoding": "type", "strings": [...], "language_hints": [...]}'
    )
    TOOL_SUBSET = ["strings_in_func", "decompile", "get_bytes"]

    def analyze(self, context):
        """Analyze strings referenced by a function.

        Args:
            context: dict with optional keys "address", "decomp", "strings" (list).

        Returns:
            dict: {"obfuscation": str, "encoding": str, "strings": list, "language_hints": list}
        """
        func_addr = context.get("address")
        decomp = context.get("decomp", "") or self._safe_decompile(func_addr)
        strings = context.get("strings", [])

        # Fetch strings from IDA if not provided
        if not strings and func_addr:
            try:
                result = self.ida.execute("strings_in_func", {"ea": func_addr})
                raw = result.get("result", result) if isinstance(result, dict) else result
                if isinstance(raw, list):
                    strings = raw
                elif isinstance(raw, str):
                    strings = [raw]
            except Exception:
                pass

        fallback = {"obfuscation": "unknown", "encoding": "unknown", "strings": strings, "language_hints": []}

        prompt = (
            f"Analyze these strings from a binary function:\n{strings[:50]}\n\n"
            f"Decompiled code snippet:\n{decomp[:2000]}"
        )
        raw = self._call_llm(prompt)
        result = self._parse_json_response(raw, fallback)

        # Ensure strings list is preserved if LLM dropped it
        if not result.get("strings"):
            result["strings"] = strings

        return result


class ProtocolAgent(SpecializedSubAgent):
    """Extracts protocol and serialization schemas from binary code."""

    SYSTEM_PROMPT = (
        "You are a protocol analysis specialist for binary reverse engineering. "
        "Identify: Protobuf, JSON, FlatBuffers, MessagePack, custom binary protocols. "
        "Extract field definitions, message types, and wire formats. "
        'Respond with JSON: {"protocol": "type", "format": "description", "fields": [...], "schema": "..."}'
    )
    TOOL_SUBSET = ["decompile", "detect_serialization", "extract_proto_fields", "strings_in_func"]

    def analyze(self, context):
        """Analyze a function for protocol/serialization patterns.

        Args:
            context: dict with optional keys "address" and "decomp".

        Returns:
            dict: {"protocol": str, "format": str, "fields": list, "schema": str}
        """
        func_addr = context.get("address")
        decomp = context.get("decomp", "") or self._safe_decompile(func_addr)

        # Optionally enrich with IDA serialization detection
        serialization_hint = ""
        if func_addr:
            try:
                result = self.ida.execute("detect_serialization", {"ea": func_addr})
                raw = result.get("result", result) if isinstance(result, dict) else result
                if raw:
                    serialization_hint = f"\nIDA serialization detection result: {str(raw)[:500]}"
            except Exception:
                pass

        fallback = {"protocol": "unknown", "format": "unknown", "fields": [], "schema": ""}

        if not decomp and not serialization_hint:
            return fallback

        prompt = (
            f"Analyze this function for protocol/serialization patterns:"
            f"{serialization_hint}\n\n"
            f"Decompiled code:\n{decomp[:3000]}"
        )
        raw = self._call_llm(prompt)
        return self._parse_json_response(raw, fallback)


class TaintAgent(SpecializedSubAgent):
    """Tracks data flow from user-controlled sources to dangerous sinks."""

    SYSTEM_PROMPT = (
        "You are a taint analysis specialist for binary reverse engineering. "
        "Identify user input sources (recv, read, fgets, scanf, getenv, command-line args) "
        "and dangerous sinks (memcpy, strcpy, sprintf, system, exec, WinExec, ShellExecute). "
        "Track data flow from source to sink. Assess vulnerability risk. "
        'Respond with JSON: {"sources": [...], "sinks": [...], "flows": [...], "risk": "low/medium/high/critical"}'
    )
    TOOL_SUBSET = ["decompile", "xrefs_to", "xrefs_from", "strings_in_func"]

    def analyze(self, context):
        """Analyze a function for taint sources and dangerous sinks.

        Args:
            context: dict with optional keys "address" and "decomp".

        Returns:
            dict: {"sources": list, "sinks": list, "flows": list, "risk": str}
        """
        func_addr = context.get("address")
        decomp = context.get("decomp", "") or self._safe_decompile(func_addr)

        fallback = {"sources": [], "sinks": [], "flows": [], "risk": "unknown"}

        if not decomp:
            return fallback

        prompt = (
            f"Analyze this function for taint sources (user-controlled inputs) "
            f"and dangerous sinks (unsafe function calls). "
            f"Trace data flows from source to sink.\n\n"
            f"Decompiled code:\n{decomp[:3000]}"
        )
        raw = self._call_llm(prompt)
        return self._parse_json_response(raw, fallback)


# ═══ ORCHESTRATOR ═══

class AgentOrchestrator:
    """Coordinates specialized sub-agents for multi-domain binary analysis.

    Usage:
        orch = AgentOrchestrator(groq_client, ida_client)
        findings = orch.analyze_function(0x140001000)
        report = orch.aggregate_findings(findings)
    """

    # Maps task type strings to agent keys
    TASK_MAP = {
        "detect_crypto":       "crypto",
        "crypto":              "crypto",
        "analyze_strings":     "string",
        "strings":             "string",
        "extract_protocol":    "protocol",
        "protocol":            "protocol",
        "schema":              "protocol",
        "taint_analysis":      "taint",
        "taint":               "taint",
        "vulnerability":       "taint",
    }

    def __init__(self, groq_client, ida_client, config=None):
        self.groq = groq_client
        self.ida = ida_client
        self.config = config or {}
        self._agents = {}
        self._results_cache = {}
        self._lock = threading.Lock()
        self._setup_default_agents()

    def _setup_default_agents(self):
        """Register the default set of specialized agents."""
        enabled = self.config.get("enabled_agents", ["crypto", "string", "protocol", "taint"])
        if "crypto" in enabled:
            self.register_agent("crypto", CryptoAgent(self.groq, self.ida))
        if "string" in enabled:
            self.register_agent("string", StringAgent(self.groq, self.ida))
        if "protocol" in enabled:
            self.register_agent("protocol", ProtocolAgent(self.groq, self.ida))
        if "taint" in enabled:
            self.register_agent("taint", TaintAgent(self.groq, self.ida))

    def register_agent(self, agent_type, agent):
        """Register a specialized agent under a given type key."""
        with self._lock:
            self._agents[agent_type] = agent

    def delegate_task(self, task_type, context):
        """Delegate a task to the appropriate specialized agent.

        Args:
            task_type: String key like "detect_crypto", "taint_analysis", etc.
            context: Analysis context dict passed to the agent's analyze().

        Returns:
            dict: Agent result, or {"error": "..."} if no agent handles the task.
        """
        agent_key = self.TASK_MAP.get(task_type, task_type)
        agent = self._agents.get(agent_key)
        if agent is None:
            return {"error": f"No agent registered for task type '{task_type}'"}
        try:
            return agent.analyze(context)
        except Exception as e:
            return {"error": str(e)}

    def analyze_function(self, func_address):
        """Run all enabled agents on a single function in parallel.

        Pre-fetches decompilation once and shares it across all agents.
        Results are cached by address.

        Args:
            func_address: Function address (int or hex string).

        Returns:
            dict: Agent type -> result dict for all enabled agents.
        """
        cache_key = str(func_address)
        with self._lock:
            if cache_key in self._results_cache:
                return self._results_cache[cache_key]

        # Pre-fetch context (decomp + strings) once to avoid duplicate IDA calls
        context = {"address": func_address}
        try:
            result = self.ida.execute("get_function_context", {"ea": func_address})
            raw = result.get("result", result) if isinstance(result, dict) else {}
            if isinstance(raw, dict):
                context["decomp"] = raw.get("decompilation", "")
                context["strings"] = raw.get("strings", [])
            elif isinstance(raw, str):
                context["decomp"] = raw
        except Exception:
            pass

        # Run all agents in parallel
        results = {}
        threads = []
        results_lock = threading.Lock()

        def _run_agent(agent_type, agent):
            try:
                agent_result = agent.analyze(dict(context))
            except Exception as e:
                agent_result = {"error": str(e)}
            with results_lock:
                results[agent_type] = agent_result

        with self._lock:
            agents_snapshot = list(self._agents.items())

        for agent_type, agent in agents_snapshot:
            t = threading.Thread(
                target=_run_agent,
                args=(agent_type, agent),
                daemon=True,
                name=f"ida_agent_{agent_type}",
            )
            threads.append(t)
            t.start()

        for t in threads:
            t.join(timeout=120)  # 2 minute max per agent

        with self._lock:
            self._results_cache[cache_key] = results

        return results

    def aggregate_findings(self, results):
        """Merge results from multiple agents into a unified report dict.

        Args:
            results: dict of {agent_type: result_dict} as returned by analyze_function().

        Returns:
            dict: Unified findings report.
        """
        report = {
            "agents_run": list(results.keys()),
            "crypto": None,
            "strings": None,
            "protocol": None,
            "taint": None,
            "risk_level": "unknown",
            "summary": [],
            "errors": [],
        }

        for agent_type, result in results.items():
            if not isinstance(result, dict):
                continue

            if "error" in result:
                report["errors"].append(f"{agent_type}: {result['error']}")
                continue

            if agent_type == "crypto":
                report["crypto"] = result
                algo = result.get("algorithm", "unknown")
                conf = result.get("confidence", 0.0)
                if algo != "unknown" and conf > 0.5:
                    report["summary"].append(
                        f"Crypto: {algo} detected (confidence {conf:.0%})"
                    )

            elif agent_type == "string":
                report["strings"] = result
                obf = result.get("obfuscation", "unknown")
                if obf not in ("unknown", "none"):
                    report["summary"].append(f"String obfuscation: {obf}")
                langs = result.get("language_hints", [])
                if langs:
                    report["summary"].append(f"Language hints: {', '.join(str(l) for l in langs)}")

            elif agent_type == "protocol":
                report["protocol"] = result
                proto = result.get("protocol", "unknown")
                if proto != "unknown":
                    report["summary"].append(f"Protocol: {proto}")

            elif agent_type == "taint":
                report["taint"] = result
                risk = result.get("risk", "unknown")
                report["risk_level"] = risk
                sources = result.get("sources", [])
                sinks = result.get("sinks", [])
                if sources or sinks:
                    report["summary"].append(
                        f"Taint: {len(sources)} source(s), {len(sinks)} sink(s), risk={risk}"
                    )

        return report

    def get_agent_status(self):
        """Return status information for all registered agents.

        Returns:
            dict: {agent_type: {"registered": bool, "tool_subset": list}}
        """
        with self._lock:
            return {
                agent_type: {
                    "registered": True,
                    "tool_subset": agent.get_tool_subset(),
                    "class": type(agent).__name__,
                }
                for agent_type, agent in self._agents.items()
            }

    def clear_cache(self, func_address=None):
        """Clear the results cache.

        Args:
            func_address: If given, clears only the cache entry for that address.
                          If None, clears the entire cache.
        """
        with self._lock:
            if func_address is not None:
                self._results_cache.pop(str(func_address), None)
            else:
                self._results_cache.clear()
