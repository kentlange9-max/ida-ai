# CLAUDE.md — Claude-Specific Context for IDA-AI

> Supplementary context for **Anthropic Claude** models working on this codebase.
> Read `AGENTS.md` first for the full project overview.

---

## Quick Orientation

**IDA-AI** is ~3500 lines of Python across 10 files. It's an autonomous reverse engineering agent that connects an LLM to IDA Pro's binary analysis tools. The LLM issues tool commands as JSON, the agent executes them via HTTP against an IDA server, and feeds results back — looping up to 300 turns.

You're likely being asked to debug, extend, or refactor this system. Here's what you need to know fast.

---

## The 5 Files That Matter

1. **`ida_ai/groq_client.py`** (360 lines) — Multi-provider LLM orchestrator. Despite the name, it handles Groq, OpenRouter, WisGate, SambaNova, and Ollama. Contains `KeyRotator` for per-key cooldown management and the main `chat()` method with 100-attempt retry loop.

2. **`ida_ai/agent.py`** (271 lines) — The brain. `Agent.chat()` runs the LLM↔tool loop. Handles JSON parsing, context pruning, empty-command nudging, and placeholder interception. This is where you'll spend most debugging time.

3. **`ida_ai/cli.py`** (1097 lines) — The largest file. Contains the REPL loop, all operation modes (freeroam, hunter, rebuild, userdebug, port), the Rich UI, and swarm worker orchestration. The `run()` function starting at line 261 is the main entry point.

4. **`ida_server.py`** (1248 lines) — Runs inside IDA Pro. Implements 30 tools (decompile, rename, struct definition, etc.), the HTTP server, batch dispatch, self-test suite, and IDA hook registration. Critical constraint: all IDA API calls must use `run_on_main()`.

5. **`ida_ai/config.py`** (96 lines) — Configuration with hardcoded defaults including all API keys. `load_config()` merges `config.json` overrides on top of `DEFAULT_CONFIG`.

---

## How the Agent Loop Works (agent.py)

This is the core loop you need to understand for most tasks:

```python
def chat(self, user_msg=None, resume=False):
    # 1. Add user message to history
    # 2. Loop up to max_turns (300):
    #    a. Prune history to last ~4 turns (keep system + initial)
    #    b. Call LLM → get raw text
    #    c. Parse JSON: extract {thoughts, commands[], done, summary}
    #    d. If no commands → nudge LLM (up to 3x), then give up
    #    e. Filter out placeholder commands ("address", "name")
    #    f. Execute valid commands via IDA batch API
    #    g. Truncate results >8000 chars
    #    h. Append results as user message
    #    i. If done=true → return
```

### JSON Parsing Strategy (`_parse()`)
The parser tries 4 approaches in order:
1. Extract from ````json` code blocks
2. `json.loads()` on the raw text
3. Find first `{` to last `}` and parse
4. Regex scan for any `{...}` containing a "commands" key

This resilience is necessary because different LLM providers format their output differently.

---

## Provider Failover Deep Dive

The `GroqClient.chat()` method (line 193) runs a 100-attempt loop:

```
Attempt loop:
├── If force_provider is set → use only that provider
├── Otherwise, iterate provider_order:
│   ├── Check if provider has keys
│   ├── Check if all keys are NOT on cooldown
│   └── Select first available provider
├── If no provider available → sleep until earliest cooldown
├── Make HTTP request to selected provider
└── Handle response:
    ├── 200 → return content + usage
    ├── 429 → rate-limit key (600s for Groq, 5s for others)
    ├── 403 → disable key for 24h
    ├── 400/422 → rotate SambaNova model, or return error
    └── Other → advance key, sleep 2s, retry
```

### Key Architectural Detail
Each provider has its own `KeyRotator` instance. The rotator maintains:
- `keys[]` — the key pool
- `idx` — current position in round-robin
- `cooldowns{}` — per-key timestamp when usable again

When `all_on_cooldown()` returns True for a provider, the orchestrator moves to the next provider in `provider_order`.

---

## Swarm Architecture (Freeroam / Rebuild)

Both modes use `concurrent.futures.ThreadPoolExecutor`:

```
Main Thread (Live Dashboard):
├── Fetch function list from IDA
├── Filter targets (sub_XXXX for freeroam, size>16 for rebuild)
├── While targets remain:
│   ├── Dispatch to available worker slots
│   ├── Wait for FIRST_COMPLETED future
│   └── Update dashboard metrics
└── Print completion summary

Worker Thread:
├── Create new Agent(groq_client=shared, ida_client=shared)
├── Register event callbacks for dashboard updates
├── Call agent.chat(prompt) — runs full autonomous loop
├── On completion: persist results (ChromaDB or state file)
└── Return worker slot to pool
```

**Important**: All workers share the same `GroqClient` instance. Key rotation is "good enough" under GIL but not perfectly deterministic.

**Rebuild mode** adds:
- Pre-fetching all IDA data before sending to LLM
- `rebuild_state.json` for resumability
- `write_source` tool verification (checks the AI actually saved a file)

---

## IDA Server Constraints

### Thread Marshaling (Critical)
```python
# EVERY IDA API call MUST go through this:
def run_on_main(fn):
    container = [None, None]
    class _Runner(object):
        def __call__(self):
            container[0] = fn()
            return 0
    idaapi.execute_sync(_Runner(), idaapi.MFF_WRITE)
    return container[0]
```
HTTP handlers run on background threads. IDA's SDK is strictly single-threaded. `batch_dispatch()` wraps multiple tool calls in a single `run_on_main` for performance.

### IDA 9.x Compatibility
The server uses try/except fallbacks for API changes:
```python
# New API (IDA 9.x):
arch = ida_ida.inf_get_procname()
# Fallback (older):
arch = idaapi.get_inf_structure().procname
```

### Caching
- Function list is cached in `_FUNC_LIST_CACHE` and invalidated via `IDB_Hooks` (rename/add/delete events)
- IDB info is cached at startup in `_IDB_INFO` to avoid cross-thread IDA API calls

---

## Bugs I've Found

1. **`_log_action` undefined** — `ida_server.py:769` in `tool_patch_bytes` calls `_log_action(...)` which doesn't exist. Should be `log_modification(ea, "patch", ...)`. This will crash if anyone uses the patch tool.

2. **Banner is outdated** — `cli.py:43` still says `Groq × IDA Pro`. Should say something like `Multi-Provider × IDA Pro`.

3. **README.md is stale** — Describes old single-provider architecture. Missing: OpenRouter, WisGate, SambaNova, provider_order, freeroam, hunter, rebuild, userdebug, web dashboard.

4. **Potential race in freeroam** — `analyzed_funcs[0] += 1` in `cli.py:660` is not atomic. Under CPython GIL this is safe, but it's fragile.

5. **Missing `_on_event` for Ollama rotator** — `ollama_rotator` gets its event handler set in `set_event_handler()`, but Ollama's "key" is always `"ollama"` and it never actually rate-limits, so the rotator is essentially a no-op.

---

## Common Modification Patterns

### Adding a New IDA Tool
```python
# 1. In ida_server.py, add the implementation:
def tool_my_new_tool(params):
    ea = _resolve(params["ea"])
    # ... do stuff with IDA API ...
    return result

# 2. Register it in the TOOLS dict (line ~852):
TOOLS = {
    ...
    "my_new_tool": tool_my_new_tool,
}

# 3. Document it in system_prompt.md so the LLM knows about it
```

### Adding a New CLI Command
```python
# In cli.py, inside the `while True:` loop (after line 401):
elif cmd == "mycommand":
    # Your logic here
    console.print("[green]Done![/]")
```

### Adding a New LLM Provider
```python
# 1. config.py — add keys + URL to DEFAULT_CONFIG
# 2. groq_client.py:
#    - Add KeyRotator in __init__
#    - Add to provider_state dict in chat()
#    - Wire event handler in set_event_handler()
# 3. cli.py:
#    - Pass keys in GroqClient() constructor (line ~268)
#    - Add to _make_status_table() display
```

---

## What NOT to Do

- **Don't call IDA API functions outside `run_on_main()`** — It will crash IDA or produce garbage data
- **Don't add type hints** — The codebase uses none; don't introduce them unless explicitly asked
- **Don't refactor the context pruning** without understanding why — The `del self.history[2:4]` pattern is intentional to keep conversation size under control for 32k-token LLMs
- **Don't trust the README** — It's outdated. Trust this file and `AGENTS.md` instead
- **Don't add new pip dependencies to `ida_server.py`** — It runs inside IDA's embedded Python which has no pip access. Standard library only.
- **Don't rename `GroqClient`** without grepping for all references — It's imported in `cli.py`, and referenced as `groq` throughout
