# GEMINI.md — Gemini-Specific Context for IDA-AI

> Supplementary context for **Google Gemini** models working on this codebase.
> Read `AGENTS.md` first for the full project overview.

---

## Quick Orientation

You are working on **IDA-AI**, an autonomous reverse engineering agent. The codebase is Python 3, ~3500 lines total, split between a CLI package (`ida_ai/`) and an IDA Pro server script (`ida_server.py`).

**Your strengths are best applied to:**
- Architecture refactors and large-scale code reorganization
- Multi-file changes that require understanding of the full dependency graph
- Performance optimization (especially the LLM orchestration pipeline)
- Documentation generation and system prompt engineering

---

## Project Entry Points

### Running the CLI
```bash
cd "d:\nerd shit\other projects\ida-ai"
python -m ida_ai
```
This invokes `ida_ai/__main__.py` → `cli.run()`.

### Running the IDA Server
Inside IDA Pro: **File → Script file** → `ida_server.py`
The server auto-starts on load (see line 1247: `start_server()`).

---

## Key Design Decisions You Should Know

### 1. The LLM Client Is Misnamed
`groq_client.py` contains the `GroqClient` class, but it handles **all 5 providers** (Groq, OpenRouter, WisGate, SambaNova, Ollama). It was originally Groq-only and grew organically. If you're asked to refactor this, the natural rename would be `LLMOrchestrator` or `ProviderClient`.

### 2. Shared State Across Swarm Workers
In swarm modes (freeroam, rebuild), all worker threads share a **single `GroqClient` instance**. The `KeyRotator` class is not explicitly thread-safe (no locks on `idx` or `cooldowns`). This works in practice because Python's GIL prevents data corruption, but it means key rotation isn't perfectly deterministic under contention.

### 3. Context Window Management
The agent uses a **TokenBudget** class for smart context eviction instead of blind deletion:
```python
# agent.py — TokenBudget-driven pruning
budget = TokenBudget.estimate_messages(self.history)
while budget > TokenBudget.MAX_TOKENS and len(self.history) > 8:
    old_pair = self.history[4:6]
    summary = self._compress_turns(old_pair)  # extract key facts
    self._record_session_fact(f"turn_{self.turn}_evicted", summary)  # persist before eviction
    self.history[4] = {"role": "user", "content": f"[PRIOR CONTEXT] {summary}"}
    del self.history[5]
```
Evicted turns are compressed into `[PRIOR CONTEXT]` blocks preserving renames, addresses, and struct definitions. Key facts are also saved to the **session graph** (`session_graph.json`) for cross-session recall via `search_session`.

### 4. JSON-Only LLM Communication
The LLM is instructed to respond ONLY in JSON format:
```json
{
  "thoughts": "...",
  "commands": [{"tool": "...", "params": {...}}],
  "done": false,
  "summary": "..."
}
```
The parser (`agent.py:_parse()`) has three fallback strategies for extracting JSON from potentially noisy LLM output.

---

## Provider Pipeline Internals

### How Failover Works
```
for attempt in range(100):
    if force_provider is set:
        use that provider exclusively
    else:
        for provider in provider_order:
            if provider has keys AND not all keys on cooldown:
                select this provider, break
        if no provider selected:
            sleep until earliest cooldown expires
    
    make HTTP request
    
    if 200: return success
    if 429: mark key as rate-limited, continue loop
    if 403: disable key for 24h, continue loop
    if 400/422 (SambaNova): rotate model, continue loop
    else: advance key, sleep 2s, continue loop
```

### Adding a New Provider
To add a new LLM provider:
1. Add keys and config to `config.py:DEFAULT_CONFIG`
2. Add a `KeyRotator` instance in `GroqClient.__init__`
3. Add provider entry to the `provider_state` dict in `GroqClient.chat()` (line ~252)
4. Wire the rotator's event handler in `set_event_handler()`
5. Pass the keys from CLI init in `cli.py:run()` (line ~268)
6. Add the provider name to `provider_order` in config
7. Add status display in `_make_status_table()` in `cli.py`

---

## IDA Server Threading Model

This is the most critical architectural constraint:

```python
def run_on_main(fn):
    """Execute fn() on IDA's main thread."""
    container = [None, None]  # [result, exception]
    class _Runner(object):
        def __call__(self):
            try:
                container[0] = fn()
            except Exception as e:
                container[1] = e
            return 0
    runner = _Runner()
    idaapi.execute_sync(runner, idaapi.MFF_WRITE)  # <-- blocks until main thread runs it
    if container[1] is not None:
        raise container[1]
    return container[0]
```

**Every single IDA API call** must go through this. The HTTP server runs on background threads, but IDA's SDK is single-threaded. The `batch_dispatch()` function optimizes this by executing multiple tools in a single `run_on_main` call.

---

## Known Issues to Be Aware Of

| Issue | Location | Severity |
|-------|----------|----------|
| `_log_action` is undefined | `ida_server.py:769` | 🔴 Bug — should be `log_modification` |
| Banner says "Groq × IDA Pro" | `cli.py:43` | 🟡 Cosmetic — should reflect multi-provider |
| No thread safety on KeyRotator | `groq_client.py:13-66` | 🟡 Low risk due to GIL |
| `README.md` is outdated | `README.md` | 🟡 Missing schema, architect, archaeology modes |

---

## Common Tasks & Where to Edit

| Task | Files to Touch |
|------|---------------|
| Add a new IDA tool | `ida_server.py` (implement + add to TOOLS dict), `system_prompt.md` (document it) |
| Add a new CLI command | `cli.py` (in the command loop, after the NEW COMMANDS section marker) |
| Change LLM behavior | `system_prompt.md` or `system_prompt_local.md` |
| Add a new provider | `config.py`, `groq_client.py`, `cli.py` (see "Adding a New Provider" above) |
| Fix agent parsing | `agent.py:_parse()` method |
| Modify the web dashboard | `web.py` (single-file FastAPI + inline HTML/JS) |
| Add schema recovery | `ida_server.py` (detect/extract/reconstruct tools), `cli.py` (schema command) |
| Add analysis mode | `cli.py` (new command), `system_prompt.md` (behavioral directive) |
| Modify session persistence | `agent.py` (_session_path, _save_session, _load_session) |
| Modify token budgeting | `agent.py` (TokenBudget class, _compress_turns) |

---

## Style Notes

- Use `console.print()` with Rich markup for CLI output
- Follow the existing pattern of `[bold color]text[/]` for styling
- Error messages use `[red]✗ message[/]`
- Status messages use `[dim]message[/]`
- Section headers in code use `# ═══ SECTION NAME ═══` with Unicode box chars
- No type hints anywhere — don't introduce them unless asked
