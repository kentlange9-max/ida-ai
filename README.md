# IDA-AI

IDA-AI is an autonomous reverse-engineering agent for IDA Pro. The agent persona
is REAPER: it can decompile, inspect xrefs, rename symbols, retype functions,
write comments, rebuild source, document binaries, and coordinate swarm-style
analysis through a local bridge running inside IDA.

The CLI talks to `ida_server.py` over localhost. LLM calls go through the
multi-provider client (`OpenRouter`, `Groq`, `WisGate`, `SambaNova`, and
optional local `Ollama` fallback, depending on `config.json`).

```text
python -m ida_ai                    http://127.0.0.1:13370
+-------------------------------+   HTTP/JSON   +--------------------------+
| CLI / Agent / Rich UI         | <-----------> | IDA Pro + ida_server.py  |
| - provider failover           |               | - decompile / xrefs      |
| - agent loop                  |               | - rename / retype        |
| - swarm workers               |               | - docs / source output   |
| - enhancement suite commands  |               | - mutation logs          |
+-------------------------------+               +--------------------------+
```

## Quick Start

### 1. Install CLI Dependencies

```bash
cd ida-ai
pip install -r requirements.txt
```

Optional enhancement dependencies live in:

```bash
pip install -r requirements-enhancement-suite.txt
```

### 2. Open Your Binary In IDA Pro

Let IDA finish auto-analysis enough that decompilation and xrefs are usable.

### 3. Start The IDA Bridge

In IDA Pro, run the server script:

```text
File -> Script file... -> select ida_server.py
```

For this checkout, the script path is:

```text
D:\nerd shit\other projects\ida-ai\ida_server.py
```

You can also paste this into IDA's Python console. Make sure the input is the
Python console/prompt, not the IDC command line:

```python
import runpy
runpy.run_path(r"D:\nerd shit\other projects\ida-ai\ida_server.py")
```

Expected IDA output:

```text
IDA-AI HTTP  -> 127.0.0.1:13370
IDA-AI JSONL -> 127.0.0.1:13371
Run CLI: python -m ida_ai
```

### 4. Verify The Bridge

From the project directory:

```bash
python debug_ida_connection.py
```

If this reports that HTTP is not reachable, IDA is open but the bridge script is
not loaded in that IDA process yet.

### 5. Launch The CLI

```bash
python -m ida_ai
```

Inside the CLI, run:

```text
status
funcs
decomp <address-or-name>
```

## Verification

Run these after changing code:

```bash
python verify_task1.py
python verify_enhancement_suite.py
```

For syntax checks on Windows PowerShell:

```powershell
$files = @("ida_server.py", "ida_plugin_ui.py", "setup_enhancements.py", "verify_task1.py", "verify_enhancement_suite.py") + (Get-ChildItem ida_ai, integrations -Filter *.py | ForEach-Object { $_.FullName })
python -m py_compile $files
```

`verify_enhancement_suite.py` is intentionally offline. It does not require live
IDA, Redis, Docker, network access, or LLM API keys.

For live IDA bridge coverage, load `ida_server.py` in IDA and run:

```bash
python verify_ida_live.py --json .tmp\ida_live_report.json
```

To include mutation tools, run against the disposable `CRACKME_live_verify.exe`
copy only:

```bash
python verify_ida_live.py --include-stateful --json .tmp\ida_live_stateful_report.json
```

Stateful mode refuses to run unless the connected IDB filename is
`CRACKME_live_verify.exe`, so it cannot accidentally mutate other IDA projects.

## Common Debugging

### IDA is open, but the CLI says disconnected

Run:

```bash
python debug_ida_connection.py
```

If `/ping` fails, load `ida_server.py` inside IDA using `File -> Script file...`.
Opening IDA alone is not enough; the bridge is a Python script running inside the
current IDA session.

### Port conflict on 13371

IDA-AI uses:

| Purpose | Default |
|---------|---------|
| IDA HTTP bridge | `127.0.0.1:13370` |
| IDA JSONL fast path | `127.0.0.1:13371` |
| Ghidra bridge | `127.0.0.1:13371` |
| Binary Ninja bridge | `127.0.0.1:13372` |

Do not run the IDA JSONL fast path and the Ghidra bridge on the same host/port
at the same time. If you use multiple backends together, move one bridge port in
`config.json`.

### The CLI starts slowly

The client first tries the JSONL fast path, then falls back to HTTP. A failed
JSONL probe should be quick; `debug_ida_connection.py` shows which transport is
active.

### API keys and config

`config.json` overrides defaults from `ida_ai/config.py`. Keep real API keys out
of shared commits. The provider order is controlled by:

```json
{
  "provider_order": ["openrouter", "groq", "wisgate", "samba"],
  "ida_server_host": "127.0.0.1",
  "ida_server_port": 13370
}
```

You can start from `config.example.json`, save your private copy as
`config.json`, and fill in whichever providers you use. `config.json` is ignored
by git. You can also provide comma-separated keys through environment variables:

```text
IDA_AI_OPENROUTER_API_KEYS
IDA_AI_GROQ_API_KEYS
IDA_AI_WISGATE_API_KEYS
IDA_AI_SAMBA_API_KEYS
```

## CLI Commands

### Agent Commands

| Command | Description |
|---------|-------------|
| `ask <question>` | Ask REAPER to analyze something with tool use. |
| `auto` | Toggle autonomous command execution. |
| `reset` | Reset conversation history. |
| Any freeform text | Treated as an agent question. |

### Direct IDA Commands

| Command | Description |
|---------|-------------|
| `decomp <ea>` | Decompile a function. |
| `microcode <ea>` | Get Hex-Rays microcode/P-code. |
| `xrefs_to <ea>` | Show xrefs to an address. |
| `xrefs_from <ea>` | Show xrefs from a function. |
| `strings <ea>` | Show strings referenced by a function. |
| `funcs [filter]` | List functions, optionally filtered by name. |
| `imports` / `exports` | List imports or exports. |
| `segments` | List binary segments. |
| `info <ea>` | Get function metadata. |
| `rename <ea> <name>` | Rename a function. |

Addresses may be hex (`0x401000`), decimal, or function names.

### Main Modes

| Command | Description |
|---------|-------------|
| `freeroam [workers]` | Swarm documentation over unnamed functions. |
| `freeroam --distributed [limit]` | Submit freeroam targets to the distributed queue. |
| `hunter` | Vulnerability scouting and taint-oriented review. |
| `rebuild [workers]` | Reconstruct source into the workspace rebuild tree. |
| `rebuild --distributed [limit]` | Submit rebuild targets to the distributed queue. |
| `userdebug` | Live debugging assistant. |
| `schema [workers]` | Recover protocol/schema definitions. |
| `architect [turns]` | Generate architecture documentation. |
| `classes` | Reconstruct RTTI/vtables/classes. |
| `diff <hash-export.json>` | Compare function hashes across binaries. |
| `whatif <scenario>` | Trace likely patch side effects. |
| `local` | Force local Ollama mode. |

### Enhancement Suite Commands

| Command | Description |
|---------|-------------|
| `cache stats` / `cache clear` | Inspect or clear the analysis cache. |
| `eta stats` / `eta train [min_samples]` | Inspect or train ETA estimation. |
| `dswarm submit [limit]` | Submit prioritized tasks to distributed swarm. |
| `dswarm worker [id] [--once]` | Run a distributed worker. |
| `dswarm status` | Show distributed task and worker status. |
| `multiagent <ea>` | Run specialized sub-agents for a function. |
| `taint <ea|all> [limit]` | Run static taint flow scanning. |
| `crypto` / `anti` | Run crypto or anti-analysis reports. |
| `similar <ea>` | Find locally similar functions. |
| `correlate import|match|clusters|graph|stats` | Correlate functions across binaries. |
| `r2` / `llvm <ea>` / `fused <ea>` | Export r2 script, LLVM-like IR, or fused decompiler output. |
| `vc commit|log|diff|rollback|snapshots|verify|prune|blame|branch|checkout|tag` | Manage IDB snapshots. |
| `collab presence|auth|comment|comments|change|conflicts|export` | Collaborative analysis helpers. |
| `query <text> [topic:x] [contains:y] [minsize:n] [arch:x64] [xref:n]` | Search knowledge with filters. |
| `query history` / `query suggest <prefix>` | Reuse natural-language queries. |
| `embed stats|index|search|export_training` | Hybrid semantic/keyword/fuzzy search. |
| `export_docs [--build]` | Generate a MkDocs-ready analysis site. |
| `sandbox <python_file> [--run]` | Dry-run or execute Python in sandbox. |
| `export_session <session.json> <out.jsonl|out.json>` | Export replay sessions. |
| `config validate` / `config migrate` | Validate or migrate config. |

### Session Commands

| Command | Description |
|---------|-------------|
| `status` | Show connection and provider status. |
| `history` | Show conversation turn count. |
| `logs` | Show the IDB workspace log directory. |
| `config` | Show current config. |
| `help` | Show help. |
| `clear` | Clear the terminal. |
| `exit` / `quit` | Exit. |

## Disassembler Bridges

IDA-AI can use `disassembler: "ida"`, `"ghidra"`, `"binja"`, or `"auto"` in
`config.json`.

| Backend | Default | Bridge |
|---------|---------|--------|
| IDA Pro | `127.0.0.1:13370` | `ida_server.py` |
| Ghidra | `127.0.0.1:13371` | `integrations/ghidra_http_bridge.py` |
| Binary Ninja | `127.0.0.1:13372` | `integrations/binja_http_bridge.py` |

## Workspace Output

When analyzing a binary, IDA-AI creates a workspace next to the IDB/binary name:

```text
Spotify.dll/
  logs/               mutation logs
  docs/               generated markdown docs
  rebuild/
    src/              reconstructed source files
    tests/            generated tests
  knowledge.json      persistent knowledge base
  rebuild_state.json  rebuild resume state
```

## Project Layout

```text
ida-ai/
  ida_server.py                    run inside IDA Pro
  debug_ida_connection.py          local bridge diagnostic
  verify_task1.py                  core infrastructure verifier
  verify_enhancement_suite.py      enhancement-suite verifier
  ida_ai/
    cli.py                         Rich interactive CLI
    agent.py                       agent loop
    groq_client.py                 multi-provider LLM client
    ida_client.py                  HTTP/JSONL client
    swarm.py                       distributed task coordination
    cache.py                       memory/disk/Redis cache
    prioritizer.py                 function scheduling
    versioning.py                  IDB snapshot logic
  integrations/
    ghidra_http_bridge.py
    binja_http_bridge.py
```
