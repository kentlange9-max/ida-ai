# AGENTS.md — IDA-AI Project Intelligence Brief

> Canonical reference for any AI agent (Gemini, Claude, GPT, etc.) working on this codebase.
> **Read this first.** It will save you hours of re-discovery.

---

## 1. What Is This Project?

**IDA-AI** is an autonomous reverse engineering agent that bridges LLM intelligence with IDA Pro's binary analysis engine. It enables an AI to autonomously decompile, rename, retype, annotate, and document binary functions — at scale — with zero human intervention.

The agent persona is named **REAPER**.

### Core Value Proposition
- Plug an LLM into IDA Pro's decompiler and symbol system
- Let it chain tool calls autonomously (up to 300 turns)
- Multi-provider failover across 5 LLM services for near-infinite uptime
- Swarm mode: spin up N workers to parallelize entire-binary analysis

---

## 2. Architecture Overview

```
┌──────────────────────────────┐                ┌───────────────────────────┐
│         CLI Process          │   HTTP/JSON    │     IDA Pro Instance      │
│     (python -m ida_ai)       │◄──────────────►│     (ida_server.py)       │
│                              │  :13370        │                           │
│  ┌────────────────────────┐  │                │  ┌─────────────────────┐  │
│  │  GroqClient            │  │                │  │  30+ IDA Tools      │  │
│  │  (Multi-Provider LLM)  │  │                │  │  (decompile, xrefs, │  │
│  │  Groq → OpenRouter →   │  │                │  │   rename, struct,   │  │
│  │  WisGate → SambaNova → │  │                │  │   patch, vtable,    │  │
│  │  Ollama (local)         │  │                │  │   gadgets, etc.)    │  │
│  └────────────────────────┘  │                │  └─────────────────────┘  │
│                              │                │                           │
│  ┌────────────────────────┐  │                │  ┌─────────────────────┐  │
│  │  Agent Loop            │  │                │  │  Batch Dispatch     │  │
│  │  (JSON tool-use cycle) │  │                │  │  (run_on_main)      │  │
│  └────────────────────────┘  │                │  └─────────────────────┘  │
│                              │                │                           │
│  ┌────────────────────────┐  │                │  ┌─────────────────────┐  │
│  │  Rich TUI / Web GUI    │  │                │  │  Mutation Logging   │  │
│  │  (cli.py / web.py)     │  │                │  │  + Context Hooks    │  │
│  └────────────────────────┘  │                │  └─────────────────────┘  │
└──────────────────────────────┘                └───────────────────────────┘
```

### Communication Protocol
- **Transport**: HTTP REST over `localhost:13370`
- **Endpoints**: `GET /ping`, `GET /info`, `POST /exec`, `POST /exec_batch`
- **Payload**: JSON `{"tool": "tool_name", "params": {...}}`
- **Thread Safety**: All IDA API calls are marshaled to the main thread via `idaapi.execute_sync()` using the `run_on_main()` wrapper

---

## 3. File Map

| File | Purpose | Lines | Critical? |
|------|---------|-------|-----------|
| `ida_server.py` | IDA-side HTTP server + 40 tool implementations. Runs inside IDA Pro. | ~1650 | ⚠️ **Yes** — touches IDA API directly |
| `ida_ai/cli.py` | Rich CLI interface, all operation modes (freeroam, hunter, rebuild, schema, architect, etc.) | ~1400 | ⚠️ **Yes** — main user interface |
| `ida_ai/agent.py` | Core agent loop: LLM ↔ tool execution cycle with JSON parsing + TokenBudget + session persistence | ~390 | ⚠️ **Yes** — brain of the system |
| `ida_ai/groq_client.py` | Multi-provider LLM orchestrator with key rotation + failover | ~360 | ⚠️ **Yes** — all LLM calls go through here |
| `ida_ai/config.py` | Configuration schema, load/save, API keys | ~101 | Moderate |
| `ida_ai/web.py` | FastAPI web dashboard with vis.js knowledge graph | ~739 | Low — cosmetic |
| `ida_ai/ida_client.py` | Thin HTTP client to the IDA server | ~50 | Low — simple wrapper |
| `system_prompt.md` | Full REAPER system prompt for cloud models (incl. new tool docs) | ~228 | Important for behavior |
| `system_prompt_local.md` | Simplified prompt for 7B local models (Ollama) | ~34 | Important for local mode |
| `ida.py` | IDA auto-analysis ETA monitor (utility script) | ~65 | No — standalone utility |
| `requirements.txt` | Python deps: requests, rich, prompt_toolkit, chromadb, sentence-transformers | 5 | Setup only |

---

## 4. LLM Provider Pipeline

The `GroqClient` class is misnamed — it's actually a **multi-provider orchestrator**. The failover chain is user-configurable via `provider_order` in `config.py`.

### Current Default Order
```
openrouter → groq → wisgate → samba → (ollama as emergency local fallback)
```

### Provider Details

| Provider | Model(s) | Keys | Cooldown on 429 |
|----------|----------|------|------------------|
| **OpenRouter** | `tencent/hy3-preview:free` | 5 keys | 5s |
| **Groq** | `meta-llama/llama-4-scout-17b-16e-instruct` | 11 keys | 600s (10min) |
| **WisGate** | `deepseek-v4-flash` | 7 keys | 5s |
| **SambaNova** | 4 models (round-robin on failure) | 7 keys | 5s |
| **Ollama** | Local DeepSeek-R1-Distill-Qwen-7B | N/A | N/A |

### Key Rotation Strategy
- **Round-robin** within each provider's key pool
- **Per-key cooldown** on HTTP 429 (rate limit)
- **Automatic failover** to the next provider when all keys in current provider are on cooldown
- **403 handling**: Key disabled for 24 hours (quota exhausted)
- **SambaNova special**: Rotates both keys AND models on failure

---

## 5. Agent Loop — How It Works

```
User Query
    ↓
Agent.chat() enters loop (max 300 turns)
    ↓
┌─→ Prune context window (keep system + initial + last ~4 turns)
│   ↓
│   Send messages to LLM via GroqClient.chat()
│   ↓
│   Parse JSON response: {thoughts, commands[], done, summary}
│   ↓
│   If no commands: nudge LLM up to 3x, then accept final answer
│   ↓
│   Filter placeholder commands (e.g. ea="address")
│   ↓
│   Execute commands via IDA server (batch dispatch)
│   ↓
│   Truncate results >8000 chars
│   ↓
│   Append results to conversation history
│   ↓
│   If done=true → emit final answer, return
│   ↓
└─→ Increment turn, loop
```

### Critical Implementation Details
- **Context window management**: Aggressively prunes to keep only system prompt + initial task + last ~4 turns (line 96-97 in agent.py)
- **Empty command retry**: If the LLM returns no commands, it gets nudged up to 3 times before the agent gives up
- **Placeholder interception**: Commands using literal placeholder values like `"address"` or `"name"` are caught and rejected with an error message
- **Ollama prompt swap**: When using local models, the system prompt automatically switches to `system_prompt_local.md` (a simplified 34-line version)

---

## 6. Operation Modes

### `ask <question>` — Single Query
Standard agent loop. User asks, agent analyzes autonomously.

### `freeroam [workers]` — Swarm Documentation
Spawns N worker threads (default 10). Each worker picks an unanalyzed `sub_XXXX` function, runs a full agent loop, and stores results in ChromaDB. Live dashboard shows all worker statuses.

### `hunter` — Vulnerability Scouting
Sequential mode focused on taint analysis. Colors dangerous functions red in IDA. Generates CVSS scores and pwntools skeletons.

### `rebuild [workers]` — Source Code Reconstruction
Swarm mode that reconstructs compilable source code from the binary. Pre-fetches all IDA data (decomp, pcode, xrefs, strings) before sending to the LLM. Supports resume via `rebuild_state.json`.

### `userdebug` — Live Debugging
Interactive debugging assistant. Uses `appcall` to inspect runtime state and explains semantic meaning of registers/memory.

### `port <path>` — Cross-IDB Knowledge Porting
Transfers analysis results from one IDB to another using pattern matching.

### `schema [workers]` — Protocol/Schema Recovery (Swarm)
Spawns N workers to scan for serialization functions (Protobuf, JSON, FlatBuffers, custom binary). Each worker uses `detect_serialization`, `extract_proto_fields`, and `reconstruct_schema` to output `.proto` files or JSON schemas.

### `architect [turns]` — Architecture Documentation
Deep 200-turn (configurable) analysis producing a comprehensive Technical Specification. Maps thread model, module boundaries, global state, data flow, IPC, and crypto.

### `archaeology` — Compiler Forensics
Identifies compiler version, optimization flags, CRT version, security features, and build configuration from PE headers and code patterns.

### `classes` — C++ RTTI Class Reconstruction
Scans MSVC + GCC RTTI structures, extracts vtables, reconstructs class hierarchies, and creates IDA struct definitions. Produces UML-style class diagrams.

### `diff <path>` — Binary Diffing
Compares function hashes between current binary and an exported JSON hash file from another IDB. Identifies new, removed, and changed functions. Agent focuses analysis on the delta.

### `whatif <scenario>` — Impact Analysis
Traces callers 3 levels deep to predict side effects of potential patches. Rates risk as Safe/Moderate/Dangerous/Critical.

### `local` — Ollama Mode
Forces all LLM calls to the local Ollama instance. Auto-boots Ollama if not running.

---

## 7. IDA Server Tools (Complete List)

### Read-Only (Query) Tools
| Tool | Purpose |
|------|---------|
| `decompile` | Hex-Rays pseudocode for a function |
| `microcode` | P-Code extraction at configurable maturity |
| `xrefs_to` / `xrefs_from` | Cross-reference analysis |
| `strings_in_func` | String literals referenced by a function |
| `imports` / `exports` | Module-level symbol enumeration |
| `list_functions` | Function listing with optional filter (cached) |
| `func_info` | Function metadata (size, type, flags) |
| `segments` | Binary segment layout |
| `get_function_context` | **MEGA-TOOL**: decomp + xrefs + strings in one call |
| `get_vtable_info` | C++ vtable pointer extraction |
| `get_bytes` | Raw byte reading |
| `find_gadgets` | ROP gadget search |
| `search_knowledge` | Query persistent knowledge base (ChromaDB semantic + substring fallback) |
| `search_session` | Search across analysis session graphs (cross-IDB) |
| `get_func_xrefs_batch` | Batch xref lookup for multiple addresses |
| `detect_serialization` | Detect protobuf/JSON/flatbuf/custom serialization patterns |
| `extract_proto_fields` | Extract protobuf field numbers and wire types |
| `scan_rtti` | Scan for C++ RTTI structures (MSVC + GCC/Itanium) |
| `reconstruct_class` | Build C++ class definition from vtable analysis |
| `get_func_hash` | SHA-256 hash of function bytes for diffing |
| `export_func_hashes` | Batch export all function hashes to JSON |
| `web_search` | DuckDuckGo web search (auto-saves results to KB) |

### Write (Mutation) Tools
| Tool | Purpose |
|------|---------|
| `rename_function` | Rename with collision-safe suffix |
| `rename_local_var` | Rename decompiler local variables |
| `rename_global` | Rename global symbols |
| `set_func_type` | Set function prototype (handles SIMD type substitution) |
| `set_lvar_type` | Cast local variables to specific types |
| `define_struct` | Create C structs in IDA's type system |
| `color_function` | Color-code functions in IDA's graph |
| `add_comment` | Add function comments |
| `write_document` | Save markdown documentation |
| `write_source` | Save reconstructed source files |
| `save_knowledge` | Persist facts to knowledge base (JSON + ChromaDB) |
| `reconstruct_schema` | Build .proto / JSON Schema from field data |
| `generate_frida_hook` | Generate smart Frida .js hook scripts |
| `patch_bytes` | Patch binary bytes directly |
| `appcall` | Execute functions via IDA debugger |

---

## 8. Threading Model

### IDA Server Side
- HTTP server runs on daemon thread(s) via `ThreadingHTTPServer`
- **ALL** IDA API calls must go through `run_on_main()` → `idaapi.execute_sync(MFF_WRITE)`
- Batch dispatch executes multiple tools in a single `run_on_main` block for performance
- Function list is cached and invalidated via `IDB_Hooks` (on rename/add/delete)

### CLI Side
- Main thread runs the prompt loop
- Context menu watcher runs on a daemon thread
- Freeroam/Rebuild modes use `ThreadPoolExecutor` with N workers
- Each swarm worker gets its own `Agent` instance (but shares the same `GroqClient`)
- `Rich.Live` dashboard refreshes at 4-10 FPS

---

## 9. Known Gotchas & Pitfalls

1. **`GroqClient` is not Groq-specific** — Despite the name, it handles all 5 providers. Don't rename it without updating all imports.

2. **Context window pruning is aggressive** — `agent.py:96-97` deletes messages 2-3 in pairs. This means long conversations lose intermediate context. This is intentional to avoid 32k token limits.

3. **IDA API thread safety** — Never call IDA SDK functions directly from HTTP handler threads. Always use `run_on_main()`.

4. **IDA 9.x compatibility** — The server handles both `ida_ida.inf_get_procname()` (IDA 9.x) and `idaapi.get_inf_structure().procname` (older) via try/except fallbacks.

5. **Banner is stale** — `cli.py:43` still says "Groq × IDA Pro" — should be updated to reflect multi-provider.

6. **API keys are in plaintext** — All keys are stored directly in `config.py` (DEFAULT_CONFIG). The user manages them manually. Don't add keys to version control.

7. **SambaNova model rotation** — When Samba returns 400/422/429, it rotates both the key AND the model. This is intentional because certain model+key combos fail while others work.

8. **Ollama auto-boot** — On Windows, Ollama is launched with `CREATE_NO_WINDOW` flag. The 5-second sleep after boot is a rough heuristic.

9. **`_log_action` reference** — `ida_server.py:769` calls `_log_action` which doesn't exist. Should be `log_modification`. This is a latent bug in `tool_patch_bytes`.

---

## 10. Configuration Reference

Config is loaded from `config.py:DEFAULT_CONFIG` and optionally overridden by `config.json` in the project root.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `groq_api_keys` | list[str] | 11 keys | Groq API keys |
| `samba_api_keys` | list[str] | 7 keys | SambaNova API keys |
| `wisgate_api_keys` | list[str] | 7 keys | WisGate API keys |
| `openrouter_api_keys` | list[str] | 5 keys | OpenRouter API keys |
| `provider_order` | list[str] | `["openrouter","groq","wisgate","samba"]` | Failover priority |
| `model` | str | `meta-llama/llama-4-scout-17b-16e-instruct` | Groq model |
| `openrouter_model` | str | `tencent/hy3-preview:free` | OpenRouter model |
| `ollama_model` | str | DeepSeek-R1-Distill-Qwen-7B (Q6_K) | Local model |
| `samba_models` | list[str] | 4 models | SambaNova model rotation pool |
| `ida_server_host` | str | `127.0.0.1` | IDA server address |
| `ida_server_port` | int | `13370` | IDA server port |
| `autonomous_mode` | bool | `true` | Start in autonomous mode |
| `max_auto_turns` | int | `300` | Max agent loop iterations |
| `max_tokens` | int | `8192` | LLM max output tokens |
| `temperature` | float | `0.3` | LLM temperature |
| `generate_yara` | bool | `false` | Append YARA generation instructions |

---

## 11. Workspace Layout (Runtime)

When the agent runs against a binary, it creates a workspace tree relative to the IDB:

```
.ida_ai_workspaces/
└── Spotify.dll/
    ├── logs/              # Mutation logs (timestamped .txt files)
    ├── docs/              # Generated markdown documentation
    ├── rebuild/           # Reconstructed source code
    │   └── src/           # Source files written by rebuild mode
    ├── knowledge.json     # Persistent knowledge base
    ├── rebuild_state.json # Resume state for rebuild mode
    └── .ida_ai_target     # Context menu bridge file
```

---

## 12. Dependencies

### CLI Side (pip)
- `requests>=2.28.0` — HTTP client for IDA server + LLM APIs
- `rich>=13.0.0` — Terminal UI (panels, tables, syntax highlighting, Live dashboard)
- `prompt_toolkit>=3.0.0` — Input history, auto-suggest, styled prompt
- `fastapi` + `uvicorn` — Web dashboard (imported lazily)
- `chromadb` — Vector storage for freeroam knowledge (imported lazily)

### IDA Side
- IDA Pro with Hex-Rays decompiler
- Python 3.x (IDA's embedded interpreter)
- Standard library only (no pip packages needed inside IDA)

---

## 13. Coding Conventions

- **No type hints** — The codebase uses dynamic typing throughout
- **No tests** — There is a self-test in `ida_server.py` but no pytest suite
- **Error handling** — Broad `except Exception` catches everywhere; errors are logged and the agent continues
- **Naming** — Snake_case for functions, PascalCase for classes
- **Comments** — Section headers use Unicode box-drawing characters (`═══`)
- **JSON everywhere** — LLM communication, IDA bridge, config, knowledge storage
