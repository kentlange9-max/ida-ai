"""Agent loop: orchestrates Groq LLM ↔ IDA tool execution."""

import json
import re
import os
import hashlib
import uuid
import time


class TokenBudget:
    """Lightweight token estimator using char-based heuristic (~4 chars/token)."""
    MAX_TOKENS = 28000  # safe margin under 32k context windows

    @staticmethod
    def estimate(text):
        return len(text) // 4

    @staticmethod
    def estimate_messages(messages):
        return sum(TokenBudget.estimate(m.get("content", "")) for m in messages)


class Agent:
    """Manages the conversation loop between the LLM and IDA tools."""

    def __init__(self, groq_client, ida_client, system_prompt=None, max_turns=25, config=None, binary_type=None):
        self.groq = groq_client
        self.ida = ida_client
        self.max_turns = max_turns
        self.history = []
        self.turn = 0
        self.autonomous = False
        self.config = config
        if self.config is None:
            try:
                from .config import get_config
                self.config = get_config()
            except Exception:
                self.config = {}
        self._multi_agent_orchestrator = None
        self._binary_type = binary_type

        # Load system prompt
        if system_prompt:
            sp = system_prompt
        else:
            sp = self._load_system_prompt()

            if self.config.get("generate_yara", False):
                sp += "\n\n### 7. YARA & Capa Generation\nWhen you encounter malicious logic, generate a YARA rule or Capa rule representing the signature in your final `summary`."

        self.history.append({"role": "system", "content": sp})

        # callbacks: on_thinking, on_commands, on_results, on_summary, on_error, on_approval
        self._callbacks = {}

    def _feature_enabled(self, name):
        return bool(self.config.get("features", {}).get(name))

    def _load_system_prompt(self):
        if self._feature_enabled("prompt_templates"):
            try:
                from .templates import PromptTemplateManager
                manager = PromptTemplateManager(
                    template_dir=self.config.get("prompt_template_dir"),
                    config=self.config,
                )
                context = {}
                try:
                    info = self.ida.get_info()
                    context.update(info if isinstance(info, dict) else {})
                except Exception:
                    pass
                if self._binary_type:
                    return manager.get_system_prompt(self._binary_type, context)
                if self.config.get("auto_detect_binary_type", True):
                    prompt, detected = manager.get_system_prompt_for_client(self.ida, context)
                    self._binary_type = detected
                    return prompt
                return manager.get_system_prompt("generic", context)
            except Exception:
                pass

        sp_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "system_prompt.md")
        if os.path.exists(sp_path):
            with open(sp_path, "r", encoding="utf-8") as f:
                return f.read()
        return "You are an autonomous reverse engineering AI agent. Respond with JSON: {\"thoughts\": ..., \"commands\": [...], \"done\": bool, \"summary\": ...}"

    def _get_orchestrator(self):
        if not self._feature_enabled("multi_agent"):
            return None
        if self._multi_agent_orchestrator is None:
            try:
                from .multi_agent import AgentOrchestrator
                self._multi_agent_orchestrator = AgentOrchestrator(self.groq, self.ida, self.config)
            except Exception:
                self._multi_agent_orchestrator = False
        return self._multi_agent_orchestrator if self._multi_agent_orchestrator is not False else None

    def _enrich_with_multi_agent(self, user_msg):
        orch = self._get_orchestrator()
        if not orch or not user_msg:
            return user_msg

        addresses = []
        for addr_text in re.findall(r'0x[0-9a-fA-F]{6,16}', user_msg):
            try:
                addr = int(addr_text, 16)
            except ValueError:
                continue
            if addr not in addresses:
                addresses.append(addr)
            if len(addresses) >= 3:
                break

        if not addresses:
            return user_msg

        findings = []
        for addr in addresses:
            try:
                results = orch.analyze_function(addr)
                report = orch.aggregate_findings(results)
                findings.append({
                    "address": hex(addr),
                    "risk_level": report.get("risk_level"),
                    "summary": report.get("summary", []),
                    "errors": report.get("errors", []),
                })
            except Exception as e:
                findings.append({"address": hex(addr), "error": str(e)})

        if not findings:
            return user_msg
        return user_msg + "\n\n[MULTI_AGENT_FINDINGS]\n" + json.dumps(findings, indent=2, default=str)

    def on(self, event, callback):
        self._callbacks[event] = callback

    def _emit(self, event, *args):
        cb = self._callbacks.get(event)
        if cb:
            return cb(*args)
        return True  # default approve

    def reset(self):
        self._save_session()  # persist before reset
        sys_msg = self.history[0] if self.history else None
        self.history = [sys_msg] if sys_msg else []
        self.turn = 0

    # ── Session Graph Persistence ──────────────────────────────
    def _session_path(self):
        """Get the workspace session graph path."""
        try:
            ld = self.ida.get_log_dir()
            if ld:
                return os.path.join(os.path.dirname(ld), "session_graph.json")
        except Exception:
            pass
        return None

    def _cross_session_path(self):
        """Get the cross-IDB session path (~/.ida_ai_sessions/)."""
        home = os.path.expanduser("~")
        sessions_dir = os.path.join(home, ".ida_ai_sessions")
        os.makedirs(sessions_dir, exist_ok=True)
        try:
            info = self.ida.get_info()
            binary_name = os.path.basename(info.get("file", "unknown"))
            return os.path.join(sessions_dir, f"{binary_name}.json")
        except Exception:
            return os.path.join(sessions_dir, "unknown.json")

    def _load_session(self):
        """Load existing session graph from workspace."""
        path = self._session_path()
        if path and os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    self._session_graph = json.load(f)
            except Exception:
                self._session_graph = {}
        else:
            self._session_graph = {}

    def _save_session(self):
        """Persist session graph to workspace + cross-IDB store."""
        if not getattr(self, '_session_graph', None):
            return
        for path in [self._session_path(), self._cross_session_path()]:
            if path:
                try:
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "w", encoding="utf-8") as f:
                        json.dump(self._session_graph, f, indent=2, default=str)
                except Exception:
                    pass

    def _record_session_fact(self, key, data):
        """Record a fact in the session graph."""
        if not hasattr(self, '_session_graph'):
            self._session_graph = {}
        self._session_graph[key] = data

    def _compress_turns(self, pair):
        """Extract key facts from a turn pair into a compact summary."""
        content = " ".join(m.get("content", "") for m in pair)
        facts = []
        # Extract renames
        for m in re.findall(r'OK:\s*(.+?->\s*\S+)', content):
            facts.append(m.strip())
        # Extract addresses mentioned
        for m in re.findall(r'0x[0-9a-fA-F]{6,16}', content):
            if m not in facts:
                facts.append(m)
        # Extract struct definitions
        for m in re.findall(r'struct\s+\w+', content):
            facts.append(m)
        # Extract error messages (important context)
        for m in re.findall(r'ERROR:\s*(.{10,60})', content):
            facts.append(f"err: {m.strip()}")
        summary = "; ".join(facts[:15]) if facts else content[:300]
        return summary

    def chat(self, user_msg=None, resume=False):
        """Send a user message and run the agent loop. Yields events."""
        if not resume:
            self.turn = 1
        # else: preserve existing turn counter for continuation
        
        # Swap system prompt for local models if needed
        is_ollama = getattr(self.groq, "active_provider", "") == "ollama" or getattr(self.groq, "force_provider", "") == "ollama"
        if is_ollama:
            lp_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "system_prompt_local.md")
            if os.path.exists(lp_path):
                with open(lp_path, "r", encoding="utf-8") as f:
                    local_sp = f.read()
                    if self.history and self.history[0]["role"] == "system":
                        self.history[0]["content"] = local_sp

        if resume:
            # Inject a continuation prompt so the LLM knows to keep going
            self.history.append({
                "role": "user",
                "content": (
                    "Your previous session was interrupted before completion. "
                    "Please CONTINUE your analysis from where you left off. "
                    "Respond with valid JSON containing a \"commands\" array to proceed with the next steps."
                )
            })
        elif user_msg:
            # Enrich with IDA context if possible
            try:
                info = self.ida.get_info()
                ctx = f"\n[IDB: {info.get('file', 'unknown')} | Arch: {info.get('arch', '?')} | Bits: {info.get('bits', '?')}]"
                user_msg += ctx
            except Exception:
                pass

            user_msg = self._enrich_with_multi_agent(user_msg)

            self.history.append({"role": "user", "content": user_msg})

        while self.turn <= self.max_turns:
            # Smart context window pruning with token budget estimation.
            # Instead of blindly deleting turns, we summarize old turns into
            # compact "previously discovered" blocks before eviction.
            # Preserves: system prompt (0) + initial task (1) + first recon (2-3)
            budget = TokenBudget.estimate_messages(self.history)
            while budget > TokenBudget.MAX_TOKENS and len(self.history) > 8:
                if len(self.history) > 6:
                    old_pair = self.history[4:6]
                    summary = self._compress_turns(old_pair)
                    # Record in session graph before evicting
                    self._record_session_fact(f"turn_{self.turn}_evicted", summary)
                    # Replace the pair with a compact summary
                    self.history[4] = {"role": "user", "content": f"[PRIOR CONTEXT] {summary}"}
                    del self.history[5]
                    budget = TokenBudget.estimate_messages(self.history)
                else:
                    break

            # Call LLM
            provider_name = getattr(self.groq, "active_provider", "LLM").capitalize()
            self._emit("status", f"Calling {provider_name} (turn {self.turn})...")
            raw, usage = self.groq.chat(self.history)

            if not raw:
                raw = "ERROR: LLM returned an empty or null response (possibly filtered)."

            if isinstance(raw, str) and raw.startswith("ERROR:"):
                self._emit("error", raw)
                return raw

            self.history.append({"role": "assistant", "content": raw})

            # Parse response
            commands, thoughts, done, summary = self._parse(raw)

            # Handle reasoning models (DeepSeek R1) that use <think> tags
            if "<think>" in raw and "</think>" in raw:
                reasoning = raw.split("<think>")[1].split("</think>")[0].strip()
                if reasoning and not thoughts:
                    thoughts = reasoning

            if thoughts:
                self._emit("thinking", thoughts)

            if summary:
                self._emit("summary", summary)

            if not commands:
                # Never trust an empty commands array — nudge the LLM to keep going.
                # Even if done=True, the model often sets it prematurely while its own
                # summary still describes more work to do.
                self._empty_cmd_retries = getattr(self, '_empty_cmd_retries', 0) + 1
                if self._empty_cmd_retries >= 5:
                    # Exhausted nudge attempts — accept whatever the model produced
                    self._empty_cmd_retries = 0
                    final_output = summary or thoughts or raw
                    if "{" in final_output and "}" in final_output:
                        import re
                        final_output = re.sub(r'\{.*\}', '', final_output, flags=re.DOTALL).strip()
                    self._emit("final_answer", final_output or raw)
                    return raw

                self._emit("status", f"No commands produced — nudging LLM to continue (retry {self._empty_cmd_retries}/5)...")
                self.history.append({
                    "role": "user",
                    "content": (
                        "You did not include any tool commands in your last response (or your response was truncated because your thoughts were too long). "
                        "Your summary mentioned next steps but you did not act on them. "
                        "You MUST respond with valid JSON containing a \"commands\" array "
                        "with at least one tool call. Keep your thoughts concise so you don't run out of space, and actually DO it by issuing the commands."
                    )
                })
                self.turn += 1
                continue

            # LLM produced commands — reset the empty-command retry counter
            self._empty_cmd_retries = 0

            # Show commands and get approval
            self._emit("commands", commands)

            if not self.autonomous:
                approved = self._emit("approval", commands)
                if not approved:
                    self.history.append({
                        "role": "user",
                        "content": "USER REJECTED the commands. Try a different approach or ask for clarification."
                    })
                    self.turn += 1
                    continue

            # Execute commands via IDA server
            try:
                # Intercept placeholders from small models (7B) to prevent infinite loops
                placeholders = ["address", "name", "your_address_here", "0xADDR", "<address>", "ea"]
                filtered_results = []
                valid_commands = []
                
                for c in commands:
                    p = c.get("params") or {}
                    if any(str(v).lower() in placeholders for v in p.values()) or any(k in placeholders and str(v) == k for k,v in p.items()):
                        filtered_results.append({
                            "tool": c.get("tool"), 
                            "result": "ERROR: You used a placeholder literal (like 'address' or 'name'). Please look at the list_functions output and use the REAL hexadecimal address (e.g. 0x180001000)."
                        })
                    else:
                        valid_commands.append(c)

                # Execute only valid ones
                if valid_commands:
                    results = self.ida.execute_batch(valid_commands)
                else:
                    results = []
                
                # Combine results
                results = filtered_results + results
            except Exception as e:
                results = [{"tool": c.get("tool"), "result": f"ERROR: {e}"} for c in commands]

            self._emit("results", results)

            # Record this turn to session log if recording is active
            self._record_turn(self.turn, self.history, raw, commands, results)

            # Smart truncation: Truncate individual tool results if they are too long
            # to ensure later tools in the same batch aren't cut off entirely.
            processed_results = []
            for res in results:
                tool_name = res.get("tool", "unknown")
                tool_res = res.get("result", "")
                
                # If it's a string and it's too long, truncate it
                if isinstance(tool_res, str) and len(tool_res) > 4000:
                    res["result"] = tool_res[:4000] + "\n... [TRUNCATED FOR CONTEXT WINDOW]"
                    res["truncated"] = True
                # If it's a list and it's too long, truncate it
                elif isinstance(tool_res, list) and len(tool_res) > 50:
                    res["result"] = tool_res[:50]
                    res["truncated_count"] = len(tool_res) - 50
                    res["result"].append(f"... [{len(tool_res)-50} more items truncated]")
                
                processed_results.append(res)

            result_str = json.dumps(processed_results, indent=2, default=str)
            
            # Final safety check for absolute max length
            if len(result_str) > 12000:
                result_str = result_str[:12000] + "\n\n... [FINAL OUTPUT TRUNCATED]"


            self.history.append({"role": "user", "content": f"TOOL_RESULTS:\n{result_str}"})

            if done:
                # If the agent issued query commands, it needs to see the results before being truly done.
                # We'll allow exit if there are no commands, or if the commands are purely 'write_document' / 'save_knowledge'.
                write_tools = {"write_document", "save_knowledge", "add_comment", "rename_function", "rename_local_var", "rename_global", "set_func_type", "set_lvar_type", "define_struct", "color_function", "patch_bytes"}
                all_writes = all(c.get("tool") in write_tools for c in commands)
                
                if not commands or all_writes:
                    self._emit("final_answer", raw)
                    return raw
                else:
                    self._emit("status", "LLM set done=True but issued query commands. Continuing so it can see the results.")

            self.turn += 1

        self._emit("error", "Max turns reached. Stopping agent loop.")
        return None

    # ── Session Recording ─────────────────────────────────────

    def _get_sessions_dir(self):
        """Get sessions directory for current binary."""
        try:
            ld = self.ida.get_log_dir()
            if ld:
                sessions_dir = os.path.join(os.path.dirname(ld), "sessions")
                os.makedirs(sessions_dir, exist_ok=True)
                return sessions_dir
        except Exception:
            pass
        return None

    def start_recording(self, session_name=None, privacy_mode=False):
        """Start recording this agent session."""
        self._recording = True
        self._privacy_mode = privacy_mode
        self._session_record = {
            "session_id": str(uuid.uuid4())[:8],
            "name": session_name or f"session_{int(time.time())}",
            "started_at": time.time(),
            "turns": [],
            "metadata": {}
        }

    def stop_recording(self):
        """Stop recording and save session to disk."""
        if not getattr(self, '_recording', False):
            return None
        self._recording = False
        sessions_dir = self._get_sessions_dir()
        if sessions_dir:
            fname = f"{self._session_record['name']}.json"
            path = os.path.join(sessions_dir, fname)
            import gzip
            # Compress if > 100 turns
            if len(self._session_record['turns']) > 100:
                with gzip.open(path + '.gz', 'wt') as f:
                    json.dump(self._session_record, f, indent=2, default=str)
                return path + '.gz'
            else:
                with open(path, 'w') as f:
                    json.dump(self._session_record, f, indent=2, default=str)
                return path
        return None

    def _record_turn(self, turn_num, messages, response, commands, results):
        """Record a single turn to the session log."""
        if not getattr(self, '_recording', False):
            return
        # Redact API keys in privacy mode
        safe_response = response
        safe_results = results
        if getattr(self, '_privacy_mode', False):
            safe_response = re.sub(r'sk-[\w-]{20,}', '[REDACTED]', safe_response)
            safe_results = json.loads(json.dumps(results, default=str))
            safe_results = json.loads(re.sub(r'sk-[\w-]{20,}', '[REDACTED]', json.dumps(safe_results, default=str)))

        self._session_record['turns'].append({
            "turn": turn_num,
            "timestamp": time.time(),
            "response_preview": safe_response[:500],
            "response": safe_response,
            "commands": commands,
            "results": safe_results,
            "result_count": len(results)
        })

    @staticmethod
    def _repair_json(text):
        """Repair common LLM JSON mistakes before parsing.

        Known issues handled:
        1. C/C++ style comments: // comment and /* comment */
        2. Unquoted hex integers: {"ea": 0x3112704} -> {"ea": "0x3112704"}
        3. Missing closing brace on command objects in arrays:
           { "tool": "x", "params": { "ea": "y" }, { "tool": "z" } }
           should be:
           { "tool": "x", "params": { "ea": "y" } }, { "tool": "z" } }
        4. Trailing commas before closing brackets: [1, 2, ] -> [1, 2 ]
        """
        # 1. Strip C-style block comments /* ... */
        text = re.sub(r'\/\*.*?\*\/', '', text, flags=re.DOTALL)

        # 2. Strip C++ style line comments // ... but preserve URLs (http:// or https://)
        text = re.sub(r'(?<!:)\/\/.*$', '', text, flags=re.MULTILINE)

        # 3. Sanitize unquoted hex integers (ignoring hex inside double-quoted strings)
        text = re.sub(r'([\[,:{]\s*)(0x[0-9a-fA-F]+)\b', r'\1"\2"', text)

        # 4. Fix missing closing brace on command objects.
        #    Pattern: "params": { ... }  ,  { "tool":
        #    The inner } closes params, but there's no } to close the command object.
        text = re.sub(
            r'("params"\s*:\s*\{[^}]*\})\s*,\s*(\{\s*"tool")',
            r'\1 }, \2',
            text
        )

        # 5. Remove trailing commas before ] or }
        text = re.sub(r',\s*([}\]])', r' \1', text)

        return text

    def _parse(self, raw):
        """Extract JSON commands from LLM response."""
        # Try ```json blocks first
        json_match = re.search(r'```json\s*(.*?)\s*```', raw, re.DOTALL)
        text = json_match.group(1) if json_match else raw.strip()

        # Apply structural repairs for common LLM JSON mistakes
        text = self._repair_json(text)

        def _get_str(val):
            if isinstance(val, (dict, list)):
                return json.dumps(val, indent=2)
            return str(val) if val else ""

        try:
            obj = json.loads(text)
            return (
                obj.get("commands", []),
                _get_str(obj.get("thoughts")),
                obj.get("done", False),
                _get_str(obj.get("summary")),
            )
        except json.JSONDecodeError:
            pass

        # Try to find the first { and last } — apply repair again on the slice
        first_brace = raw.find('{')
        last_brace = raw.rfind('}')
        if first_brace != -1 and last_brace != -1:
            try:
                text = self._repair_json(raw[first_brace:last_brace+1])
                obj = json.loads(text)
                if "commands" in obj or "thoughts" in obj:
                    return (
                        obj.get("commands", []),
                        _get_str(obj.get("thoughts")),
                        obj.get("done", False),
                        _get_str(obj.get("summary")),
                    )
            except json.JSONDecodeError:
                pass

        # Try to find any JSON object with "commands" key
        for match in re.finditer(r'\{(?:[^{}]|\{[^{}]*\})*\}', raw):
            try:
                repaired = self._repair_json(match.group())
                obj = json.loads(repaired)
                if "commands" in obj:
                    return (
                        obj.get("commands", []),
                        _get_str(obj.get("thoughts")),
                        obj.get("done", False),
                        _get_str(obj.get("summary")),
                    )
            except json.JSONDecodeError:
                continue

        return [], "", False, ""
