"""Rich CLI interface for IDA-AI Agent."""

import json
import sys
import os
import time

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.syntax import Syntax
from rich.markdown import Markdown
from rich.text import Text
from rich.live import Live
from rich.layout import Layout
from rich.columns import Columns
from rich.prompt import Prompt, Confirm
from rich import box

from prompt_toolkit import PromptSession
from prompt_toolkit.history import FileHistory
from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
from prompt_toolkit.formatted_text import HTML

from .config import get_config, load_config, save_config
from .groq_client import GroqClient
from .ida_client import IDAClient
from .agent import Agent

console = Console()

# ─── ASCII Banner ───────────────────────────────────────────────
BANNER = r"""[bold bright_red]
  ██▓▓█████▄  ▄▄▄          ▄▄▄       ██▓
 ▓██▒▒██▀ ██▌▒████▄       ▒████▄    ▓██▒
 ▒██▒░██   █▌▒██  ▀█▄     ▒██  ▀█▄  ▒██▒
 ░██░░▓█▄   ▌░██▄▄▄▄██    ░██▄▄▄▄██ ░██░
 ░██░░▒████▓  ▓█   ▓██▒    ▓█   ▓██▒░██░
 ░▓   ▒▒▓  ▒  ▒▒   ▓▒█░    ▒▒   ▓▒█░░▓
  ▒░  ░ ▒  ▒   ▒   ▒▒ ░     ▒   ▒▒ ░ ▒ ░
  ░   ░ ░  ░   ░   ▒        ░   ▒    ░
        ░          ░  ░         ░  ░[/]
[dim]Autonomous Reverse Engineering Agent • Multi-Provider LLM × IDA Pro[/dim]
"""

# Per-instance prompt colors and labels (up to 5 instances)
INSTANCE_STYLES = {
    1: {"color": "ansired",       "label": "①", "rich_color": "bright_red"},
    2: {"color": "ansiblue",      "label": "②", "rich_color": "bright_blue"},
    3: {"color": "ansigreen",     "label": "③", "rich_color": "bright_green"},
    4: {"color": "ansiyellow",    "label": "④", "rich_color": "bright_yellow"},
    5: {"color": "ansimagenta",   "label": "⑤", "rich_color": "bright_magenta"},
}

HELP_TEXT = """
[bold cyan]Agent Commands[/]
  [green]ask[/] [dim]<question>[/dim]     Ask the AI to analyze something
  [green]resume[/]              Resume the last session (if it hit max turns or rate limit)
  [green]freeroam[/] [dim][--distributed limit][/dim] Start autonomous documentation mode
  [green]dswarm[/] [dim]submit|worker|status[/dim]  Distributed swarm task queue
  [green]rebuild[/] [dim][workers|--distributed limit][/dim] Reconstruct source code from the binary
  [green]hunter[/]              Start endless Vulnerability Scouting mode
  [green]userdebug[/]           Live debugging state monitor
  [green]port[/] [dim]<path>[/dim]        Port knowledge from another IDB database
  [green]auto[/]                Toggle autonomous / interactive mode
  [green]reset[/]               Reset conversation history

[bold cyan]Advanced Modes[/]
  [green]database[/] [dim][workers][/dim]  Stuff all IDA knowledge into ChromaDB for semantic search
  [green]schema[/] [dim][workers][/dim]    Automated Protocol/Schema Recovery (Protobuf, JSON, etc.)
  [green]architect[/] [dim][turns][/dim]  Generate architecture specification document
  [green]archaeology[/]         Compiler & build environment identification
  [green]classes[/]             C++ RTTI class hierarchy reconstruction
  [green]diff[/] [dim]<path>[/dim]        Binary diff analysis against exported hash file
  [green]whatif[/] [dim]<scenario>[/dim]  Impact analysis before patching
  [green]multiagent[/] [dim]<ea>[/dim]    Run specialized crypto/string/protocol/taint agents
  [green]taint[/] [dim]<ea|all> [limit][/dim] Run static taint flow scan
  [green]crypto[/]              Generate a crypto constants usage report
  [green]anti[/]                Detect anti-debug, anti-VM, and obfuscation patterns
  [green]similar[/] [dim]<ea>[/dim]       Find locally similar functions
  [green]correlate[/] [dim]import|match|clusters|graph[/dim] Cross-binary correlation
  [green]r2[/]                  Generate an r2pipe analysis script
  [green]llvm[/] [dim]<ea>[/dim]          Export decompiled C for LLVM lifting
  [green]fused[/] [dim]<ea>[/dim]         Fused/consensus decompile wrapper
  [green]export_docs[/] [dim][--build][/dim] Generate MkDocs-ready documentation site
  [green]sandbox[/] [dim]<python_file> [--run][/dim] Dry-run/check generated Python code
  [green]audit[/]               Verify mutation audit hash chain

[bold cyan]Direct IDA Commands[/]
  [green]decomp[/] [dim]<ea>[/dim]        Decompile a function
  [green]microcode[/] [dim]<ea>[/dim]     Get P-Code / microcode
  [green]xrefs_to[/] [dim]<ea>[/dim]      Show xrefs TO address
  [green]xrefs_from[/] [dim]<ea>[/dim]    Show xrefs FROM function
  [green]strings[/] [dim]<ea>[/dim]       Show strings in function
  [green]funcs[/] [dim][filter][/dim]      List functions (optional filter)
  [green]imports[/]             List all imports
  [green]exports[/]             List all exports
  [green]segments[/]            List all segments
  [green]info[/] [dim]<ea>[/dim]          Get function info
  [green]rename[/] [dim]<ea> <name>[/dim] Rename a function
  [green]patch[/] [dim]<ea> <hex>[/dim]   Patch bytes at address (e.g. EB 05)
  [green]context[/] [dim]<ea>[/dim]       Get full analysis context for a function

[bold cyan]Session[/]
  [green]status[/]              Show connection & key status
  [green]history[/]             Show conversation turn count
  [green]session[/]             Show/clear session graph
  [green]logs[/]                Show log directory
  [green]web[/]                 Start the local web dashboard
  [green]config[/]              Show current config
  [green]help[/]                Show this help
  [green]clear[/]               Clear screen
  [green]exit[/] / [green]quit[/]          Exit

[bold cyan]Query & Replay[/]
  [green]query[/] [dim]<description>[/dim]  Natural language search in knowledge base
  [green]embed[/] [dim]stats|index|search|export_training[/dim] Hybrid embedding utilities
  [green]replay[/] [dim]<file>[/dim]        Replay a recorded session (.json or .json.gz)
  [green]record[/] [dim][name][/dim]        Start/stop recording the current session
  [green]export_session[/] [dim]<session> <out.jsonl|out.json>[/dim] Export replay/training data
  [green]cache[/] [dim]stats|clear[/dim]    Show or clear analysis cache
  [green]eta[/] [dim]stats|train[/dim]       Progress predictor controls
  [green]vc[/] [dim]commit|log|diff|rollback|snapshots|verify|prune|blame[/dim]  Version snapshots
  [green]collab[/] [dim]presence|comment|comments|change|conflicts|export[/dim] Collaborative state

[bold cyan]Multi-Instance[/]
  Run up to 5 terminals simultaneously:
    [green]python -m ida_ai[/]     Instance ① (default)
    [green]python -m ida_ai 2[/]   Instance ②
    [green]python -m ida_ai 3[/]   Instance ③
  Each gets its own prompt color and history.
  All share the same IDA server connection.
"""


def _make_status_table(ida: IDAClient, groq: GroqClient, agent: Agent):
    t = Table(box=box.ROUNDED, title="Status", title_style="bold bright_cyan")
    t.add_column("Component", style="cyan")
    t.add_column("Value", style="white")

    ida_ok = ida.ping()
    t.add_row("IDA Server", "[green]● Connected[/]" if ida_ok else "[red]● Disconnected[/]")
    
    if groq.active_provider == "groq":
        provider_label = f"[green]Groq[/] ({groq.groq_model})"
    elif groq.active_provider == "wisgate":
        provider_label = f"[magenta]WisGate[/] ({groq.wisgate_model})"
    elif groq.active_provider == "openrouter":
        provider_label = f"[bright_cyan]OpenRouter[/] ({groq.openrouter_model})"
    elif groq.active_provider == "samba":
        provider_label = f"[yellow]SambaNova[/] ({groq._samba_current_model()})"
    elif groq.active_provider == "custom":
        provider_label = f"[bright_green]Custom[/] ({groq.custom_model})"
    else:
        provider_label = f"[dim]None[/]"
        
    t.add_row("Active Provider", provider_label)
    t.add_row("Provider Order", ", ".join(groq.provider_order))
    t.add_row("Groq Keys", f"{groq.groq_rotator.total_keys} keys (active: #{groq.groq_rotator.active_key_index + 1})")
    t.add_row("OpenRouter Keys", f"{groq.openrouter_rotator.total_keys} keys")
    t.add_row("Samba Keys", f"{groq.samba_rotator.total_keys} keys × {len(groq.samba_models)} models")
    t.add_row("Requests Made", str(groq.total_requests))
    t.add_row("Tokens Used", f"{groq.total_tokens_used:,}")
    t.add_row("Mode", "[yellow]⚡ Autonomous[/]" if agent.autonomous else "[blue]🛡 Interactive[/]")
    t.add_row("Turn", str(agent.turn))
    try:
        cache = ida.cache_stats()
        if cache.get("enabled"):
            t.add_row("Analysis Cache", f"{cache.get('hits', 0)} hits / {cache.get('misses', 0)} misses ({cache.get('hit_rate', 0):.0%})")
        else:
            t.add_row("Analysis Cache", "[dim]disabled[/]")
    except Exception:
        pass

    if ida_ok:
        try:
            info = ida.get_info()
            t.add_row("IDB File", info.get("file", "?"))
            t.add_row("Architecture", f"{info.get('arch', '?')} / {info.get('bits', '?')}-bit")
        except Exception:
            pass
    return t


def _render_tool_result(tool, result):
    """Pretty-print a single tool result."""
    if isinstance(result, str):
        if result.startswith("ERROR:"):
            console.print(f"  [red]✗ {tool}[/]: {result}")
        elif result.startswith("OK:"):
            console.print(f"  [green]✓ {tool}[/]: {result}")
        else:
            # Decompilation or microcode — show as syntax
            console.print(Panel(
                Syntax(result, "c", theme="monokai", line_numbers=True, word_wrap=True),
                title=f"[bold cyan]{tool}[/]",
                border_style="dim",
                padding=(0, 1),
            ))
    elif isinstance(result, list):
        if not result:
            console.print(f"  [dim]{tool}: (empty)[/]")
            return
        # Try to make a table
        if isinstance(result[0], dict):
            t = Table(box=box.SIMPLE_HEAVY, title=tool, title_style="bold cyan")
            for k in result[0].keys():
                t.add_column(k, style="white", overflow="fold")
            for row in result[:50]:
                t.add_row(*[_fmt_val(v) for v in row.values()])
            if len(result) > 50:
                t.add_row(*["..." for _ in result[0]])
            console.print(t)
        else:
            for item in result[:30]:
                console.print(f"  • {item}")
    elif isinstance(result, dict):
        if "error" in result:
            console.print(f"  [red]✗ {tool}[/]: {result['error']}")
        elif tool == "get_function_context":
            # Pretty-print the mega-tool output
            info = result.get("info", {})
            console.print(Panel(f"[bold cyan]{info.get('name', 'unknown')}[/] @ {info.get('ea', '?')} (Size: {info.get('size', '?')})", title="Function Context", border_style="bright_blue"))
            
            # Decompilation
            _render_tool_result("decompile", result.get("decomp", ""))
            
            # Xrefs & Strings
            x_to = result.get("xrefs_to", [])
            x_from = result.get("xrefs_from", [])
            strs = result.get("strings", [])
            
            t = Table(box=box.SIMPLE, show_header=True, title="Function Metadata")
            t.add_column("Xrefs To", style="green")
            t.add_column("Xrefs From", style="yellow")
            t.add_column("Strings", style="magenta")
            
            # Zip them together for a compact view
            max_rows = max(len(x_to), len(x_from), len(strs))
            for i in range(min(max_rows, 15)):
                xto = f"{x_to[i]['from_func']} ({x_to[i]['from']:#x})" if i < len(x_to) else ""
                xfr = f"{x_from[i]['to_name']} ({x_from[i]['to']:#x})" if i < len(x_from) else ""
                st = f"\"{strs[i]['value'][:30]}...\"" if i < len(strs) else ""
                t.add_row(xto, xfr, st)
            
            if max_rows > 15:
                t.add_row("...", "...", "...")
            console.print(t)
        else:
            t = Table(box=box.SIMPLE, show_header=False)
            t.add_column("Key", style="cyan")
            t.add_column("Value", style="white")
            for k, v in result.items():
                t.add_row(k, _fmt_val(v))
            console.print(Panel(t, title=f"[bold cyan]{tool}[/]", border_style="dim"))
    else:
        console.print(f"  {tool}: {result}")


def _fmt_val(v):
    if isinstance(v, int) and v > 0xFFFF:
        return f"{v:#x}"
    return str(v)


def _direct_ida_cmd(ida: IDAClient, cmd: str, args: list):
    """Execute a direct IDA command (not through the agent)."""
    tool_map = {
        "decomp": ("decompile", lambda a: {"ea": _parse_ea(a[0])} if a else {}),
        "microcode": ("microcode", lambda a: {"ea": _parse_ea(a[0]), "maturity": int(a[1]) if len(a) > 1 else 7} if a else {}),
        "xrefs_to": ("xrefs_to", lambda a: {"ea": _parse_ea(a[0])} if a else {}),
        "xrefs_from": ("xrefs_from", lambda a: {"ea": _parse_ea(a[0])} if a else {}),
        "strings": ("strings_in_func", lambda a: {"ea": _parse_ea(a[0])} if a else {}),
        "funcs": ("list_functions", lambda a: {"filter": a[0] if a else ""}),
        "imports": ("imports", lambda a: {}),
        "exports": ("exports", lambda a: {}),
        "segments": ("segments", lambda a: {}),
        "info": ("func_info", lambda a: {"ea": _parse_ea(a[0])} if a else {}),
        "rename": ("rename_function", lambda a: {"ea": _parse_ea(a[0]), "name": a[1]} if len(a) >= 2 else {}),
        "patch": ("patch_bytes", lambda a: {"ea": _parse_ea(a[0]), "bytes": " ".join(a[1:])} if len(a) >= 2 else {}),
        "context": ("get_function_context", lambda a: {"ea": _parse_ea(a[0])} if a else {}),
    }

    if cmd not in tool_map:
        return False

    tool, param_fn = tool_map[cmd]
    try:
        params = param_fn(args)
    except (IndexError, ValueError) as e:
        console.print(f"[red]Missing or invalid arguments: {e}[/]")
        return True

    if not params and cmd not in ("funcs", "imports", "exports", "segments"):
        console.print(f"[red]Missing arguments for '{cmd}'. See 'help'.[/]")
        return True

    with console.status(f"[cyan]Executing {tool}...", spinner="dots"):
        try:
            result = ida.execute(tool, params)
            res_data = result.get("result", result)
            _render_tool_result(tool, res_data)
        except Exception as e:
            console.print(f"[red]Error: {e}[/]")

    return True


def _parse_ea(s):
    """Parse an address — hex string or int or name."""
    s = s.strip()
    try:
        if s.startswith("0x") or s.startswith("0X"):
            return int(s, 16)
        if all(c in "0123456789abcdefABCDEF" for c in s) and len(s) >= 6:
            return int(s, 16)
        return int(s)
    except ValueError:
        return s  # treat as function name


def _prioritize_targets_if_enabled(targets, ida, cfg):
    """Return targets sorted by FunctionPrioritizer score when enabled."""
    if not cfg.get("features", {}).get("function_prioritization"):
        return targets
    try:
        from .prioritizer import FunctionPrioritizer
        algorithm = cfg.get("prioritization_algorithm", "centrality")
        prioritizer = FunctionPrioritizer(ida)
        queue = prioritizer.get_priority_queue(algorithm)
        score_by_ea = {ea: score for ea, _name, score in queue}

        def _score(target):
            ea = target.get("ea") or target.get("address") or target.get("start_ea")
            return score_by_ea.get(ea, 0.0)

        for target in targets:
            target["_priority_score"] = _score(target)
        return sorted(targets, key=lambda item: item.get("_priority_score", 0.0), reverse=True)
    except Exception:
        return targets


def _workspace_from_ida(ida):
    try:
        log_dir = ida.get_log_dir()
        return os.path.dirname(log_dir) if log_dir else "."
    except Exception:
        return "."


def _submit_distributed_targets(ida, cfg, mode="freeroam", limit=100):
    from .swarm import SwarmCoordinator
    backend = cfg.get("swarm_backend", "redis")
    url = cfg.get("swarm_redis_url") if backend == "redis" else cfg.get("swarm_rabbitmq_url")
    coord = SwarmCoordinator(backend=backend, connection_url=url)
    funcs = ida.execute("list_functions", {})
    funcs = funcs.get("result", funcs) if isinstance(funcs, dict) else funcs
    targets = [f for f in funcs if str(f.get("name", "")).startswith("sub_")]
    targets = _prioritize_targets_if_enabled(targets, ida, cfg)[:int(limit or 100)]
    submitted = 0
    for idx, target in enumerate(targets):
        score = float(target.get("_priority_score", 0.0) or 0.0)
        priority = max(1, int(1000 - (score * 1000))) if score else idx + 10
        coord.submit_task("analyze_function", {
            "ea": target.get("ea"),
            "name": target.get("name"),
            "mode": mode,
        }, priority=priority)
        submitted += 1
    return {"submitted": submitted, "mode": mode, "stats": coord.get_stats(), "workers": coord.get_worker_status()}


def run(instance_id=1):
    """Main CLI entry point.
    
    Args:
        instance_id: Instance number 1-5. Each instance gets its own
                     prompt color, history file, and session isolation.
                     Run multiple terminals with different IDs to use
                     ask, freeroam, rebuild etc. simultaneously.
    """
    style = INSTANCE_STYLES.get(instance_id, INSTANCE_STYLES[1])
    console.print(BANNER)
    if instance_id > 1:
        console.print(f"[bold {style['rich_color']}]━━━ Instance {style['label']}  (#{instance_id}) ━━━[/]")

    cfg = load_config()

    # Init clients
    groq = GroqClient(
        keys=cfg["groq_api_keys"],
        model=cfg["model"],
        url=cfg["groq_url"],
        max_tokens=cfg["max_tokens"],
        temperature=cfg["temperature"],
        samba_keys=cfg.get("samba_api_keys", []),
        samba_models=cfg.get("samba_models", []),
        samba_url=cfg.get("samba_url", "https://api.sambanova.ai/v1/chat/completions"),
        wisgate_keys=cfg.get("wisgate_api_keys", []),
        wisgate_url=cfg.get("wisgate_url", "https://api.wisgate.ai/v1/chat/completions"),
        openrouter_keys=cfg.get("openrouter_api_keys", []),
        openrouter_url=cfg.get("openrouter_url", "https://openrouter.ai/api/v1/chat/completions"),
        openrouter_model=cfg.get("openrouter_model", "tencent/hy3-preview:free"),
        ollama_url=cfg.get("ollama_url"),
        ollama_model=cfg.get("ollama_model"),
        provider_order=cfg.get("provider_order", ["groq", "wisgate", "openrouter", "samba"]),
    )
    groq.custom_model_url = cfg.get("custom_model_url")
    groq.custom_model_auth = cfg.get("custom_model_auth")
    groq.custom_model = cfg.get("custom_model", groq.custom_model)
    if groq.custom_model_url and "custom" not in groq.provider_order:
        groq.provider_order = ["custom"] + list(groq.provider_order)

    if cfg.get("features", {}).get("parallel_instances"):
        from .instance_pool import InstancePool
        pool_count = cfg.get("instance_count") or os.cpu_count() or 1
        ida = InstancePool(
            host=cfg["ida_server_host"],
            base_port=cfg.get("instance_base_port", cfg["ida_server_port"]),
            count=int(pool_count),
            ida_path=cfg.get("ida_path"),
            idb_path=cfg.get("idb_path"),
            script_path=cfg.get("ida_server_script"),
        )
        ida.start_health_monitor()
        if cfg.get("ida_path") and cfg.get("idb_path"):
            ida.launch_all(wait_seconds=5)
    else:
        ida = IDAClient(host=cfg["ida_server_host"], port=cfg["ida_server_port"], config=cfg)
    agent = Agent(groq, ida, max_turns=cfg["max_auto_turns"], config=cfg)
    agent.autonomous = cfg["autonomous_mode"]

    # Wire up agent events to Rich output
    def on_thinking(thoughts):
        console.print(Panel(
            Text(thoughts, style="italic"),
            title="[bold yellow]💭 Thinking[/]",
            border_style="yellow",
            padding=(0, 1),
        ))

    def on_commands(commands):
        t = Table(box=box.ROUNDED, title="📋 Pending Commands", title_style="bold magenta")
        t.add_column("#", style="dim", width=3)
        t.add_column("Tool", style="cyan")
        t.add_column("Params", style="white", overflow="fold")
        for i, c in enumerate(commands, 1):
            t.add_row(str(i), c.get("tool", "?"), json.dumps(c.get("params", {}), default=str))
        console.print(t)

    def on_results(results):
        console.print("\n[bold green]━━━ Results ━━━[/]")
        for r in results:
            _render_tool_result(r.get("tool", "?"), r.get("result", ""))
        console.print("[bold green]━━━━━━━━━━━━━━━[/]\n")

    def on_summary(summary):
        console.print(Panel(summary, title="[bold bright_green]📊 Summary[/]", border_style="green"))

    def on_final_answer(raw):
        # Try to extract summary from JSON
        try:
            obj = json.loads(raw)
            if "summary" in obj:
                console.print("\n[bold bright_blue]══════════════════ 🏁 FINAL RUNDOWN ══════════════════[/]")
                console.print(Panel(Markdown(obj["summary"]), border_style="blue", padding=(1, 2)))
                return
        except (json.JSONDecodeError, TypeError):
            pass
        
        console.print("\n[bold bright_blue]══════════════════ 🏁 FINAL RUNDOWN ══════════════════[/]")
        console.print(Panel(Markdown(raw), border_style="blue", padding=(1, 2)))

    def on_approval(commands):
        return Confirm.ask(f"[yellow]Execute {len(commands)} command(s)?[/]", default=True)

    def on_status(msg):
        console.print(f"  [dim]{msg}[/]")

    def on_error(msg):
        console.print(f"[red]✗ {msg}[/]")

    agent.on("thinking", on_thinking)
    agent.on("commands", on_commands)
    agent.on("results", on_results)
    agent.on("summary", on_summary)
    agent.on("final_answer", on_final_answer)
    agent.on("approval", on_approval)
    agent.on("status", on_status)
    agent.on("error", on_error)

    groq.set_event_handler(lambda lvl, msg: on_error(msg) if lvl == "error" else on_status(msg))

    # Check IDA connection
    console.print()
    if ida.ping():
        try:
            info = ida.get_info()
            console.print(f"[green]● Connected to IDA[/] — {info.get('file', '?')} ({info.get('arch', '?')}/{info.get('bits', '?')}-bit)")
        except Exception:
            console.print("[green]● Connected to IDA[/]")
    else:
        console.print("[red]● IDA server not found[/] — run [bold]ida_server.py[/] inside IDA Pro first")
        console.print(f"  [dim]Expected at {cfg['ida_server_host']}:{cfg['ida_server_port']}[/]")

    inst_tag = f" #{instance_id}" if instance_id > 1 else ""
    console.print(f"[dim]Mode: {'⚡ Autonomous' if agent.autonomous else '🛡 Interactive'}{inst_tag} | Type [bold]help[/] for commands[/]\n")

    # Prompt session with per-instance history
    hist_dir = os.path.dirname(os.path.dirname(__file__))
    hist_suffix = f"_{instance_id}" if instance_id > 1 else ""
    hist_path = os.path.join(hist_dir, f".ida_ai_history{hist_suffix}")
    session = PromptSession(
        history=FileHistory(hist_path),
        auto_suggest=AutoSuggestFromHistory(),
    )

    # Context Menu Watcher Thread
    def watch_context_menu():
        try:
            ld = ida.get_log_dir()
            if not ld: return
            target_file = os.path.join(os.path.dirname(ld), ".ida_ai_target")
        except: return
        
        while True:
            time.sleep(1)
            if os.path.exists(target_file):
                try:
                    with open(target_file, "r") as f:
                        msg = f.read()
                    os.remove(target_file)
                    
                    def do_insert():
                        session.default_buffer.insert_text(f"ask {msg}")
                    
                    if hasattr(session.app, "loop") and session.app.loop:
                        session.app.loop.call_soon_threadsafe(do_insert)
                except Exception:
                    pass

    import threading
    t = threading.Thread(target=watch_context_menu, daemon=True)
    t.start()

    while True:
        try:
            prompt_color = style["color"]
            prompt_label = f"ida-ai{style['label']}" if instance_id > 1 else "ida-ai"
            raw_input = session.prompt(
                HTML(f"<{prompt_color}><b>{prompt_label}</b></{prompt_color}><ansiwhite> ❯ </ansiwhite>"),
            ).strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Goodbye.[/]")
            break

        if not raw_input:
            continue

        parts = raw_input.split(None, 1)
        cmd = parts[0].lower()
        rest = parts[1] if len(parts) > 1 else ""
        args = rest.split() if rest else []

        # ── Session commands ──
        if cmd in ("exit", "quit", "q"):
            console.print("[dim]Goodbye.[/]")
            break

        elif cmd == "help":
            console.print(HELP_TEXT)

        elif cmd == "clear":
            console.clear()
            console.print(BANNER)

        elif cmd == "status":
            console.print(_make_status_table(ida, groq, agent))

        elif cmd == "history":
            console.print(f"[cyan]Conversation turns:[/] {agent.turn}")
            console.print(f"[cyan]Messages in history:[/] {len(agent.history)}")

        elif cmd == "reset":
            agent.reset()
            console.print("[green]Session reset.[/]")

        elif cmd == "auto":
            agent.autonomous = not agent.autonomous
            mode = "[yellow]⚡ Autonomous[/]" if agent.autonomous else "[blue]🛡 Interactive[/]"
            console.print(f"Mode: {mode}")

        elif cmd == "config":
            if args and args[0] == "validate":
                from .migration import validate_config
                result = validate_config(cfg)
                console.print(Panel(
                    Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"),
                    title="[bold cyan]Configuration Validation[/]",
                    border_style="green" if result.get("ok") else "red",
                ))
            elif args and args[0] == "migrate":
                from .migration import migrate_config_file
                cfg_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "config.json")
                result = migrate_config_file(cfg_path)
                cfg = load_config()
                console.print(Panel(
                    Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"),
                    title="[bold cyan]Configuration Migration[/]",
                    border_style="cyan",
                ))
            else:
                console.print(Panel(
                    Syntax(json.dumps(cfg, indent=2), "json", theme="monokai"),
                    title="[bold cyan]Configuration[/]",
                    border_style="dim",
                ))

        elif cmd == "logs":
            try:
                log_dir = ida.get_log_dir()
                console.print(f"[cyan]Log directory:[/] {log_dir}")
            except Exception:
                console.print("[red]Cannot reach IDA server.[/]")
                
        elif cmd == "web":
            console.print("[bold green]Starting Web Dashboard...[/]")
            from .web import run_web
            import threading
            wt = threading.Thread(target=run_web, args=(8000,), daemon=True)
            wt.start()
            import webbrowser
            webbrowser.open("http://127.0.0.1:8000")
            console.print("[dim]Web dashboard running on http://127.0.0.1:8000[/]")

        # ── Direct IDA commands ──
        elif _direct_ida_cmd(ida, cmd, args):
            pass  # handled

        elif cmd == "resume":
            if not agent.history or len(agent.history) <= 1:
                console.print("[yellow]Nothing to resume. Use 'ask' to start a query.[/]")
                continue
            console.print("[bold cyan]🔄 Resuming last agent session...[/]")
            agent.autonomous = True
            agent.chat(resume=True)

        # ── Agent query (ask or freeform) ──
        elif cmd == "ask" or (cmd == "local" and len(parts) > 1 and parts[1] == "ask"):
            is_local = (cmd == "local")
            query = " ".join(parts[2:]) if (is_local and len(parts) > 2) else (rest if not is_local else "")
            
            if not query and not is_local:
                # Treat empty 'ask' as resume
                if not agent.history or len(agent.history) <= 1:
                    console.print("[yellow]Usage: ask <your question>[/]")
                else:
                    console.print("[bold cyan]🔄 Resuming last agent session...[/]")
                    agent.autonomous = True
                    agent.chat(resume=True)
                continue

            if is_local:
                groq.force_provider = "ollama"
                console.print("[bold green]🏠 Local Chat Mode Active (Ollama)[/]")
                console.print("[dim]Type 'exit' to return to main menu[/]\n")

            try:
                agent.autonomous = True
                if query:
                    # Initial query
                    agent.chat(query)
                
                # If it's local ask, always stay in the loop
                if is_local:
                    while True:
                        q = Prompt.ask("[bold green]Local Agent > [/]")
                        if q.lower() in ["exit", "quit", "back", "done"]:
                            break
                        if not q.strip():
                            continue
                        agent.chat(q)
            except KeyboardInterrupt:
                console.print("\n[bold yellow]🛑 Local Chat stopped by user (Ctrl+C).[/]")
            finally:
                if is_local:
                    groq.force_provider = None
            console.print()

        elif cmd in ["freeroam", "local"]:
            num_workers = 10
            if len(parts) > 1 and parts[1].isdigit():
                num_workers = int(parts[1])
            if "--distributed" in args or "distributed" in args:
                try:
                    dist_idx = args.index("--distributed") if "--distributed" in args else args.index("distributed")
                    limit = int(args[dist_idx + 1]) if len(args) > dist_idx + 1 and args[dist_idx + 1].isdigit() else 100
                    with console.status("[cyan]Submitting freeroam targets to distributed swarm...", spinner="dots"):
                        result = _submit_distributed_targets(ida, cfg, mode="freeroam", limit=limit)
                    console.print(Panel(
                        Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"),
                        title="[bold cyan]Distributed Freeroam[/]",
                        border_style="cyan",
                    ))
                except Exception as e:
                    console.print(f"[red]Distributed freeroam submission failed: {e}[/]")
                continue
            
            is_local = (cmd == "local")
            if is_local:
                groq.force_provider = "ollama"
                console.print(f"\n[bold green]🏠 Entering Local Swarm Mode ({num_workers} Workers - Ollama) (Ctrl+C to stop)[/]")
            else:
                console.print(f"\n[bold yellow]🚀 Entering Freeroam Swarm Mode ({num_workers} Workers) (Ctrl+C to stop)[/]")
            
            import concurrent.futures
            import queue
            from rich.console import Group
            from rich.progress import Progress, BarColumn, TextColumn
            
            try:
                import chromadb
                chroma_client = chromadb.PersistentClient(path="./chroma_db")
                chroma_collection = chroma_client.get_or_create_collection(name="ida_functions")
            except Exception as e:
                console.print(f"[red]Warning: Failed to load ChromaDB ({e}). Vector storage will be disabled.[/]")
                chroma_collection = None
            
            executor = concurrent.futures.ThreadPoolExecutor(max_workers=num_workers)
            futures_map = {}  # future -> target
            
            # State for the UI
            worker_status = {i: {"target": "Idle", "status": "Waiting...", "turn": 0, "start": time.time()} for i in range(num_workers)}
            worker_ids = queue.Queue()
            for i in range(num_workers): worker_ids.put(i)
            
            total_funcs = [0]
            analyzed_funcs = [0]
            try:
                from .progress import ETAEstimator
                _ld = ida.get_log_dir()
                eta_estimator = ETAEstimator(os.path.dirname(_ld) if _ld else None)
            except Exception:
                eta_estimator = None
            
            class SwarmDashboard:
                def __rich__(self):
                    pct = (analyzed_funcs[0] / total_funcs[0]) * 100 if total_funcs[0] > 0 else 0
                    eta_text = ""
                    if eta_estimator:
                        try:
                            remaining_for_eta = available_targets
                        except Exception:
                            remaining_for_eta = None
                        eta = eta_estimator.update(analyzed_funcs[0], total_funcs[0], remaining_items=remaining_for_eta)
                        eta_text = f" | ETA: {eta['eta_human']} ({eta['method']}, {eta['rate_per_minute']} func/min)"
                    prog_text = Text(f"Progress: {analyzed_funcs[0]:,} / {total_funcs[0]:,} functions analyzed ({pct:.2f}%){eta_text}", style="bold cyan")
                    
                    t = Table(box=box.ROUNDED, title=f"[bold bright_magenta]🐝 Freeroam Swarm Status ({num_workers} Active)[/]", width=110)
                    t.add_column("Worker", style="cyan", width=10, justify="center")
                    t.add_column("Target", style="yellow", width=25)
                    t.add_column("Turn", style="magenta", width=6, justify="center")
                    t.add_column("Elapsed", style="dim", width=8, justify="right")
                    t.add_column("Current Task", style="white")
                    
                    now = time.time()
                    for i in range(num_workers):
                        st = worker_status[i]
                        elapsed = f"{now - st['start']:.1f}s" if st["target"] != "Idle" else "-"
                        turn_str = str(st["turn"]) if st["turn"] > 0 else "-"
                        t.add_row(f"Worker {i+1}", st["target"], turn_str, elapsed, st["status"])
                        
                    return Group(prog_text, t)

            def analyze_target(t, wid):
                started = time.time()
                success = False
                worker_status[wid]["target"] = t['name']
                worker_status[wid]["status"] = "Initializing Agent..."
                worker_status[wid]["turn"] = 0
                worker_status[wid]["start"] = started
                
                worker = Agent(groq_client=groq, ida_client=ida, config=cfg)
                worker.autonomous = True
                worker.max_turns = 30
                
                def _on_summary(msg):
                    worker_status[wid].update({"status": "[green]✓ Analysis Complete[/]"})
                    if chroma_collection:
                        try:
                            # Fetch the final name directly from IDA in case it was renamed
                            info = ida.execute("func_info", {"ea": hex(t.get("ea", 0))})
                            final_name = info.get("result", {}).get("name", t['name']) if isinstance(info, dict) else t['name']
                            
                            chroma_collection.upsert(
                                documents=[msg],
                                metadatas=[{"original_name": t['name'], "current_name": final_name, "ea": hex(t.get('ea', 0))}],
                                ids=[hex(t.get('ea', 0))]
                            )
                        except Exception:
                            pass # Fail silently so swarm doesn't crash

                worker.on("status", lambda msg: worker_status[wid].update({"status": msg}))
                worker.on("error", lambda msg: worker_status[wid].update({"status": f"[red]Error: {msg}[/]"}))
                worker.on("summary", _on_summary)
                
                # Track turn counts
                worker.on("commands", lambda cmds: worker_status[wid].update({"turn": worker.turn, "status": f"Executing {len(cmds)} commands..."}))
                worker.on("thinking", lambda ctx: worker_status[wid].update({"turn": worker.turn, "status": "Thinking..."}))
                worker.on("results", lambda res: None)
                worker.on("final_answer", lambda raw: None)

                prompt = (
                    f"FREEROAM TARGET: Please deeply analyze the function `{t['name']}` at address `{t.get('ea', 0):#x}`. "
                    "Before starting, consider using 'search_knowledge' to recall any relevant global structs or facts. "
                    "Decompile it, rename it, define/apply structs, add comments, and finally use the 'write_document' tool to generate a markdown file. "
                    "If you discover a critical global fact (like an important struct or algorithm), use 'save_knowledge' to remember it for future functions. "
                    "Set done=true when you have fully documented this specific function."
                )
                try:
                    worker.chat(prompt)
                    success = True
                finally:
                    if success and eta_estimator:
                        eta_estimator.record_item(
                            hex(t.get("ea", 0)),
                            time.time() - started,
                            {
                                "size": t.get("size", 0),
                                "priority_score": t.get("_priority_score", 0.0),
                            },
                        )
                    time.sleep(1.5)
                    worker_status[wid]["target"] = "Idle"
                    worker_status[wid]["status"] = "Waiting..."
                    worker_status[wid]["turn"] = 0
                    worker_ids.put(wid)

            try:
                with console.status("[cyan]Fetching initial target list from IDA (this may take a moment)...", spinner="dots"):
                    funcs = ida.execute("list_functions", {})
                    if isinstance(funcs, dict) and "result" in funcs: funcs = funcs["result"]
                    total_funcs[0] = len(funcs)
                    available_targets = [f for f in funcs if str(f.get("name", "")).startswith("sub_")]
                    available_targets = _prioritize_targets_if_enabled(available_targets, ida, cfg)
                    analyzed_funcs[0] = total_funcs[0] - len(available_targets)
                    if eta_estimator:
                        eta_estimator.start(total_funcs[0])
                
                with Live(SwarmDashboard(), console=console, refresh_per_second=10) as live:
                    while True:
                        if not available_targets and not futures_map:
                            break
                            
                        # Dispatch available targets until workers are full
                        while len(futures_map) < num_workers and available_targets and not worker_ids.empty():
                            t = available_targets.pop(0)
                            wid = worker_ids.get()
                            fut = executor.submit(analyze_target, t, wid)
                            futures_map[fut] = t

                        # Wait for at least one worker to finish
                        if futures_map:
                            done, not_done = concurrent.futures.wait(futures_map.keys(), return_when=concurrent.futures.FIRST_COMPLETED)
                            for d in done:
                                t = futures_map.pop(d)
                                try:
                                    d.result() 
                                    analyzed_funcs[0] += 1
                                except Exception:
                                    pass

                console.print("\n[bold green]🎉 All functions analyzed! Swarm complete.[/]")
            except KeyboardInterrupt:
                console.print("\n[bold yellow]🛑 Swarm stopped by user (Ctrl+C).[/]")
                executor.shutdown(wait=False)
            finally:
                groq.force_provider = None
            console.print()

        elif cmd == "hunter":
            console.print("\n[bold red]🎯 Entering HUNTER Mode (Vulnerability Scouting)[/]")
            agent.autonomous = True
            agent.max_turns = 30

            try:
                while True:
                    with console.status("[red]Scouting binary for unanalyzed target functions...", spinner="dots"):
                        funcs = ida.execute("list_functions", {})
                        if isinstance(funcs, dict) and "result" in funcs:
                            funcs = funcs["result"]

                    total = len(funcs)
                    unanalyzed = [f for f in funcs if str(f.get("name", "")).startswith("sub_")]
                    unanalyzed = _prioritize_targets_if_enabled(unanalyzed, ida, cfg)
                    analyzed = total - len(unanalyzed)

                    if not unanalyzed:
                        console.print("\n[bold green]🎉 All functions scouted![/]")
                        break

                    target = unanalyzed[0]
                    pct = (analyzed / total) * 100 if total > 0 else 0
                    
                    console.print(f"\n[bold bright_red]═════════════ 🎯 HUNTER TARGET ═════════════[/]")
                    console.print(f"[bold red]Progress:[/] {analyzed} / {total} functions scouted ({pct:.1f}%)")
                    console.print(f"[bold red]Target:[/]   [yellow]{target['name']}[/] @ {target.get('ea', 0):#x}")
                    console.print(f"[bold bright_red]════════════════════════════════════════════[/]\n")

                    prompt = (
                        f"HUNTER MODE TARGET: Please analyze the function `{target['name']}` at address `{target.get('ea', 0):#x}`. "
                        "Your sole focus is Taint Analysis and Exploit Primitive Discovery. Ignore routine renaming. "
                        "Follow user-controlled data into inner loops. Look for memcpy/strcpy buffer overflows, integer wraps, "
                        "use-after-free, or logic bypasses. If a vulnerability is found, use 'color_function' with '0x0000FF' "
                        "(Red in IDA BGR) to flag the Danger Zone. Use 'add_comment' to explain the vulnerability. "
                        "Set done=true when you have fully analyzed this specific function for vulnerabilities."
                    )

                    agent.reset()
                    agent.chat(prompt)

            except KeyboardInterrupt:
                console.print("\n[bold yellow]🛑 Hunter Mode stopped by user (Ctrl+C).[/]")
            console.print()

        elif cmd == "rebuild":
            num_workers = 5
            if args and args[0].isdigit():
                num_workers = int(args[0])
            if "--distributed" in args or "distributed" in args:
                try:
                    dist_idx = args.index("--distributed") if "--distributed" in args else args.index("distributed")
                    limit = int(args[dist_idx + 1]) if len(args) > dist_idx + 1 and args[dist_idx + 1].isdigit() else 100
                    with console.status("[cyan]Submitting rebuild targets to distributed swarm...", spinner="dots"):
                        result = _submit_distributed_targets(ida, cfg, mode="rebuild", limit=limit)
                    console.print(Panel(
                        Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"),
                        title="[bold cyan]Distributed Rebuild[/]",
                        border_style="cyan",
                    ))
                except Exception as e:
                    console.print(f"[red]Distributed rebuild submission failed: {e}[/]")
                continue

            console.print("\n[bold bright_cyan]🔨 REBUILD MODE — Source Code Reconstruction[/]")
            console.print("[dim]Reconstructs the binary into compilable source code function-by-function.[/]\n")

            import concurrent.futures
            import queue
            import threading
            from rich.console import Group

            ext_map = {
                "c++": "cpp", "cpp": "cpp", "c": "c", "rust": "rs",
                "python": "py", "go": "go", "java": "java",
                "c#": "cs", "csharp": "cs", "zig": "zig",
            }

            # ── State management ──────────────────────────────────────
            # Resolve state path relative to IDA workspace
            try:
                _ld = ida.get_log_dir()
                state_dir = os.path.dirname(_ld) if _ld else "."
            except Exception:
                state_dir = "."
            state_path = os.path.join(state_dir, "rebuild_state.json")
            state_lock = threading.RLock()

            def _load_state():
                if os.path.exists(state_path):
                    try:
                        with open(state_path, "r", encoding="utf-8") as f:
                            return json.load(f)
                    except Exception:
                        pass
                return None

            def _save_state(state):
                with state_lock:
                    state["last_updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
                    tmp = state_path + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as f:
                        json.dump(state, f, indent=2, default=str)
                    # Atomic rename on Windows isn't guaranteed, but close enough
                    if os.path.exists(state_path):
                        os.remove(state_path)
                    os.rename(tmp, state_path)

            # ── Resume or new session ─────────────────────────────────
            existing_state = _load_state()
            resuming = False

            if existing_state and existing_state.get("completed"):
                n_done = len(existing_state.get("completed", []))
                n_fail = len(existing_state.get("failed", []))
                console.print(f"[bold yellow]⚡ Found existing rebuild session:[/]")
                console.print(f"   Language: [cyan]{existing_state.get('language', '?')}[/]")
                console.print(f"   Completed: [green]{n_done}[/] | Failed: [red]{n_fail}[/]")
                console.print(f"   Started: [dim]{existing_state.get('started_at', '?')}[/]\n")

                choice = Prompt.ask("[bold yellow]Resume this session or start fresh?[/]", choices=["resume", "fresh"], default="resume")
                if choice == "resume":
                    resuming = True
                    language = existing_state["language"]
                    description = existing_state["description"]
                    file_ext = existing_state["file_ext"]
                    console.print(f"[green]Resuming rebuild in {language}...[/]\n")
                else:
                    # Archive old state
                    archive = state_path + f".bak.{int(time.time())}"
                    os.rename(state_path, archive)
                    console.print(f"[dim]Old state archived to {os.path.basename(archive)}[/]\n")
                    existing_state = None

            if not resuming:
                language = Prompt.ask("[bold cyan]Target language[/]", default="C++")
                description = Prompt.ask("[bold cyan]Brief description of what this application does[/]")
                
                # Resilient extension mapping
                file_ext = "txt"
                lang_low = language.lower()
                for k, v in ext_map.items():
                    if k in lang_low:
                        file_ext = v
                        break

            # ── Initialize state ──────────────────────────────────────
            if resuming and existing_state:
                state = existing_state
            else:
                state = {
                    "language": language,
                    "description": description,
                    "file_ext": file_ext,
                    "num_workers": num_workers,
                    "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "last_updated": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "total_functions": 0,
                    "skipped_thunks": 0,
                    "completed": [],   # list of hex EA strings
                    "failed": [],      # list of {"ea": hex, "name": str, "error": str}
                }

            completed_set = set(state.get("completed", []))
            failed_eas = {e["ea"] for e in state.get("failed", [])}

            # ── Worker infrastructure ─────────────────────────────────
            executor = concurrent.futures.ThreadPoolExecutor(max_workers=num_workers)
            futures_map = {}

            worker_status = {i: {"target": "Idle", "status": "Waiting...", "turn": 0, "start": time.time()} for i in range(num_workers)}
            worker_ids = queue.Queue()
            for i in range(num_workers):
                worker_ids.put(i)

            total_funcs = [0]
            rebuilt_funcs = [len(completed_set)]
            failed_funcs = [len(failed_eas)]
            session_start = time.time()
            try:
                from .progress import ETAEstimator
                eta_estimator = ETAEstimator(state_dir)
            except Exception:
                eta_estimator = None

            class RebuildDashboard:
                def __rich__(self):
                    pct = (rebuilt_funcs[0] / total_funcs[0]) * 100 if total_funcs[0] > 0 else 0
                    elapsed = time.time() - session_start
                    elapsed_str = f"{int(elapsed // 3600)}h {int((elapsed % 3600) // 60)}m {int(elapsed % 60)}s"
                    rate = rebuilt_funcs[0] / (elapsed / 60) if elapsed > 10 else 0
                    eta_text = ""
                    if eta_estimator:
                        try:
                            remaining_for_eta = targets
                        except Exception:
                            remaining_for_eta = None
                        eta = eta_estimator.update(rebuilt_funcs[0], total_funcs[0], remaining_items=remaining_for_eta)
                        eta_text = f" | ETA: {eta['eta_human']} ({eta['method']}, {eta['confidence']:.0%})"

                    prog_text = Text(
                        f"Progress: {rebuilt_funcs[0]:,} / {total_funcs[0]:,} rebuilt ({pct:.1f}%) "
                        f"| Failed: {failed_funcs[0]} | {language} | {elapsed_str} | {rate:.1f} func/min{eta_text}",
                        style="bold cyan"
                    )

                    t = Table(box=box.ROUNDED, title=f"[bold bright_cyan]🔨 Rebuild Swarm ({num_workers} Workers)[/]", width=120)
                    t.add_column("Worker", style="cyan", width=10, justify="center")
                    t.add_column("Function", style="yellow", width=30)
                    t.add_column("Turn", style="magenta", width=6, justify="center")
                    t.add_column("Elapsed", style="dim", width=8, justify="right")
                    t.add_column("Status", style="white")

                    now = time.time()
                    for i in range(num_workers):
                        st = worker_status[i]
                        elapsed = f"{now - st['start']:.1f}s" if st["target"] != "Idle" else "-"
                        turn_str = str(st["turn"]) if st["turn"] > 0 else "-"
                        t.add_row(f"Worker {i+1}", st["target"], turn_str, elapsed, st["status"])

                    return Group(prog_text, t)

            def _prefetch(func_entry):
                """Pre-fetch all IDA data for a function before sending to the AI."""
                ea = func_entry.get("ea", 0)
                data = {"name": func_entry["name"], "ea": ea, "size": func_entry.get("size", 0)}
                for tool, key, params in [
                    ("decompile", "decompiled", {"ea": ea}),
                    ("microcode", "pcode", {"ea": ea, "maturity": 7}),
                    ("func_info", "info", {"ea": ea}),
                    ("xrefs_to", "xrefs_to", {"ea": ea}),
                    ("xrefs_from", "xrefs_from", {"ea": ea}),
                    ("strings_in_func", "strings", {"ea": ea}),
                ]:
                    try:
                        r = ida.execute(tool, params)
                        raw = r.get("result", r) if isinstance(r, dict) else r
                        if isinstance(raw, (list, dict)):
                            text = json.dumps(raw, default=str, indent=2)
                        else:
                            text = str(raw)
                        # Truncate very large outputs (pcode can be enormous)
                        data[key] = text[:6000] if len(text) > 6000 else text
                    except Exception as e:
                        data[key] = f"UNAVAILABLE ({e})"
                return data

            # ── Debug Logger ──────────────────────────────────
            _debug_log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "debug_rebuild.log")
            def _dbg(msg, wid=None):
                prefix = f"[W{wid}]" if wid is not None else "[MAIN]"
                line = f"{time.strftime('%H:%M:%S')} {prefix} {msg}\n"
                try:
                    with open(_debug_log_path, "a", encoding="utf-8") as f:
                        f.write(line)
                except Exception:
                    pass
            # Clear old log on fresh start
            try:
                with open(_debug_log_path, "w") as f:
                    f.write(f"=== Rebuild Debug Log — {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n")
                    f.write(f"Workers: {num_workers} | Language: {language}\n\n")
            except Exception:
                pass

            def rebuild_one(func_entry, wid):
                started = time.time()
                ea_hex = hex(func_entry.get("ea", 0))
                func_name = func_entry["name"]
                worker_status[wid].update({"target": func_name, "status": "Pre-fetching data...", "turn": 0, "start": started})
                _dbg(f"START {func_name} ({ea_hex})", wid)

                try:
                    # Pre-fetch
                    try:
                        data = _prefetch(func_entry)
                        _dbg(f"PREFETCH OK for {func_name} (decomp: {len(data.get('decompiled',''))} chars)", wid)
                    except Exception as e:
                        _dbg(f"PREFETCH FAIL for {func_name}: {e}", wid)
                        worker_status[wid]["status"] = f"[red]Prefetch failed: {e}[/]"
                        raise RuntimeError(f"Prefetch failed for {func_name}: {e}")

                    # Check if decompilation is available — skip if not
                    if data.get("decompiled", "").startswith("ERROR:") or data.get("decompiled") == "UNAVAILABLE":
                        _dbg(f"SKIP {func_name} — no decompilation", wid)
                        worker_status[wid]["status"] = "[dim]Skipped (no decompilation)[/]"
                        with state_lock:
                            state["completed"].append(ea_hex)
                            _save_state(state)
                        return "skipped"

                    worker_status[wid]["status"] = "Reconstructing..."

                    worker = Agent(groq_client=groq, ida_client=ida, config=cfg)
                    worker.autonomous = True
                    worker.max_turns = 20

                    # Track whether write_source was called successfully
                    write_succeeded = [False]

                    def _on_results(results):
                        for r in results:
                            if r.get("tool") == "write_source":
                                res = r.get("result", "")
                                if isinstance(res, str) and res.startswith("OK:"):
                                    write_succeeded[0] = True

                    # Use default arg to capture wid correctly in lambdas
                    worker.on("status", lambda msg, _w=wid: worker_status[_w].update({"status": msg}))
                    worker.on("error", lambda msg, _w=wid: worker_status[_w].update({"status": f"[red]{msg}[/]"}))
                    worker.on("summary", lambda msg, _w=wid: worker_status[_w].update({"status": "[green]✓ Rebuilt[/]"}))
                    worker.on("commands", lambda cmds, _w=wid: worker_status[_w].update({"turn": worker.turn, "status": f"Executing {len(cmds)} cmds..."}))
                    worker.on("thinking", lambda ctx, _w=wid: worker_status[_w].update({"turn": worker.turn, "status": "Analyzing..."}))
                    worker.on("results", _on_results)
                    worker.on("final_answer", lambda raw: None)

                    safe_name = func_name.replace(":", "_").replace("<", "_").replace(">", "_").replace("*", "_").replace(" ", "_")

                    prompt = (
                        f"REBUILD TARGET: Reconstruct `{data['name']}` (address {data['ea']:#x}, size {data['size']} bytes) in **{language}**.\n\n"
                        f"APPLICATION CONTEXT: {description}\n\n"
                        "Below is ALL available data for this function. Your ONLY job is to produce a faithful source code reconstruction.\n\n"
                        f"═══ DECOMPILED PSEUDOCODE ═══\n{data['decompiled']}\n\n"
                        f"═══ MICROCODE (P-CODE) ═══\n{data['pcode']}\n\n"
                        f"═══ FUNCTION INFO ═══\n{data['info']}\n\n"
                        f"═══ CROSS-REFERENCES TO (callers) ═══\n{data['xrefs_to']}\n\n"
                        f"═══ CROSS-REFERENCES FROM (callees) ═══\n{data['xrefs_from']}\n\n"
                        f"═══ STRINGS REFERENCED ═══\n{data['strings']}\n\n"
                        "INSTRUCTIONS:\n"
                        f"1. Reconstruct this function in {language} — match the original logic EXACTLY.\n"
                        "2. Use meaningful variable names inferred from usage (not v1/a1).\n"
                        "3. Preserve the control flow — do NOT simplify, refactor, or 'improve' the code.\n"
                        "4. Add brief inline comments for non-obvious operations.\n"
                        "5. If you need to check a callee's signature, use the 'decompile' tool.\n"
                        "6. Include proper #include / import / use statements at the top.\n"
                        f"7. When done, use 'write_source' with {{\"filename\": \"{safe_name}.{file_ext}\", \"subdir\": \"src\", \"content\": \"<your full source code>\"}} to save the file.\n"
                        "8. Set done=true after saving.\n\n"
                        "CRITICAL: Faithfulness over elegance. Reproduce what the binary does, not what you think it should do."
                    )

                    try:
                        _dbg(f"SENDING PROMPT (length {len(prompt)}) to LLM...", wid)
                        out = worker.chat(prompt)
                        _dbg(f"LLM RESPONSE:\n{'-'*40}\n{str(out)}\n{'-'*40}", wid)
                    except Exception as e:
                        _dbg(f"CHAT FAIL for {func_name}: {type(e).__name__}: {e}", wid)
                        raise RuntimeError(f"Agent error for {func_name}: {e}")

                    if not write_succeeded[0]:
                        # FALLBACK: If the LLM was too weak to output JSON but output raw C++ code instead
                        raw_out = str(out)
                        if "```cpp" in raw_out or "```c" in raw_out or "```" in raw_out or ("{" in raw_out and "}" in raw_out and "return" in raw_out):
                            _dbg(f"FALLBACK TRIGGERED for {func_name}. Extracting raw code block.", wid)
                            raw_code = raw_out
                            if "```cpp" in raw_code:
                                raw_code = raw_code.split("```cpp")[1].split("```")[0].strip()
                            elif "```c" in raw_code:
                                raw_code = raw_code.split("```c")[1].split("```")[0].strip()
                            elif "```" in raw_code:
                                raw_code = raw_code.split("```")[1].split("```")[0].strip()
                            
                            try:
                                _dbg(f"EXECUTING FALLBACK WRITE for {func_name} (code length {len(raw_code)})...", wid)
                                res = worker.ida.execute_batch([{"tool": "write_source", "params": {"filename": f"{safe_name}.{file_ext}", "subdir": "src", "content": raw_code}}])
                                _dbg(f"FALLBACK WRITE RESULT: {res}", wid)
                                write_succeeded[0] = True
                            except Exception as e:
                                _dbg(f"FALLBACK WRITE EXCEPTION: {e}", wid)

                    if not write_succeeded[0]:
                        _dbg(f"NO WRITE for {func_name}. Asking agent to fix it...", wid)
                        try:
                            out2 = worker.chat("You finished the analysis but forgot to call `write_source`. You MUST call `write_source` with the source code content to save it. Please do so now.")
                            _dbg(f"SECOND LLM RESPONSE:\n{'-'*40}\n{str(out2)}\n{'-'*40}", wid)
                            # Secondary fallback check
                            raw_out = str(out2)
                            if "```cpp" in raw_out or "```c" in raw_out or "```" in raw_out:
                                raw_code = raw_out.split("```")[1].strip()
                                if raw_code.startswith("cpp\n") or raw_code.startswith("c\n"):
                                    raw_code = "\n".join(raw_code.split("\n")[1:])
                                _dbg(f"EXECUTING SECOND FALLBACK WRITE...", wid)
                                res2 = worker.ida.execute_batch([{"tool": "write_source", "params": {"filename": f"{safe_name}.{file_ext}", "subdir": "src", "content": raw_code}}])
                                _dbg(f"SECOND FALLBACK WRITE RESULT: {res2}", wid)
                                write_succeeded[0] = True
                        except Exception as e:
                            _dbg(f"SECOND FALLBACK WRITE EXCEPTION: {e}", wid)
                            
                        if not write_succeeded[0]:
                            last_msg = ""
                            for m in reversed(worker.history):
                                if m["role"] == "assistant":
                                    last_msg = str(m.get("content", ""))[:500]
                                    break
                            _dbg(f"STILL NO WRITE for {func_name}. Last assistant msg: {last_msg}", wid)
                            raise RuntimeError(f"AI did not successfully call write_source for {func_name}")

                    # ── Auto Unit Test Generation (fire-and-forget) ──
                    # Run in a detached thread so it doesn't block the
                    # rebuild worker from returning its slot to the pool.
                    def _gen_test(_fname=func_name, _safe=safe_name, _ext=file_ext, _lang=language):
                        try:
                            tw = Agent(groq_client=groq, ida_client=ida, config=cfg)
                            tw.autonomous = True
                            tw.max_turns = 8
                            for evt in ["status","error","commands","thinking","results","final_answer","summary"]:
                                tw.on(evt, lambda *a: None)
                            tw.chat(
                                f"Generate a {_lang} unit test for `{_fname}`. "
                                f"Source is at src/{_safe}.{_ext}. "
                                "Use gtest (C/C++) or pytest (Python). "
                                "Include edge cases. "
                                f"Save with write_source {{\"filename\": \"test_{_safe}.{_ext}\", \"subdir\": \"tests\"}}. "
                                "Set done=true after saving."
                            )
                        except Exception:
                            pass
                    import threading
                    threading.Thread(target=_gen_test, daemon=True).start()

                    # Mark success in state
                    with state_lock:
                        state["completed"].append(ea_hex)
                        _save_state(state)

                    if eta_estimator:
                        eta_estimator.record_item(
                            ea_hex,
                            time.time() - started,
                            {
                                "size": func_entry.get("size", 0),
                                "priority_score": func_entry.get("_priority_score", 0.0),
                            },
                        )

                    return "ok"

                finally:
                    # ALWAYS return worker slot to pool and reset dashboard
                    _dbg(f"DONE {func_name} — returning slot", wid)
                    time.sleep(0.5)
                    worker_status[wid].update({"target": "Idle", "status": "Waiting...", "turn": 0})
                    worker_ids.put(wid)

            try:
                with console.status("[cyan]Fetching function list from IDA...", spinner="dots"):
                    funcs = ida.execute("list_functions", {})
                    if isinstance(funcs, dict) and "result" in funcs:
                        funcs = funcs["result"]
                    # Filter out tiny thunks/stubs (< 16 bytes)
                    all_targets = [f for f in funcs if f.get("size", 0) >= 16]
                    skipped_count = len(funcs) - len(all_targets)

                    # Skip already-completed functions
                    targets = [f for f in all_targets if hex(f.get("ea", 0)) not in completed_set]
                    targets = _prioritize_targets_if_enabled(targets, ida, cfg)
                    total_funcs[0] = len(all_targets)
                    if eta_estimator:
                        eta_estimator.start(total_funcs[0])
                        eta_estimator.update(rebuilt_funcs[0], total_funcs[0])

                    # Update state with totals
                    state["total_functions"] = total_funcs[0]
                    state["skipped_thunks"] = skipped_count
                    _save_state(state)

                if resuming:
                    console.print(f"[bold green]Resuming: {len(targets)} functions remaining ({len(completed_set)} already done, {skipped_count} thunks skipped).[/]\n")
                else:
                    console.print(f"[bold green]Found {total_funcs[0]} functions to rebuild (skipped {skipped_count} thunks/stubs).[/]\n")

                with Live(RebuildDashboard(), console=console, refresh_per_second=4) as live:
                    while True:
                        if not targets and not futures_map:
                            break

                        while len(futures_map) < num_workers and targets and not worker_ids.empty():
                            t = targets.pop(0)
                            wid = worker_ids.get()
                            fut = executor.submit(rebuild_one, t, wid)
                            futures_map[fut] = t

                        if futures_map:
                            done, not_done = concurrent.futures.wait(
                                futures_map.keys(),
                                timeout=0.5,
                                return_when=concurrent.futures.FIRST_COMPLETED
                            )
                            for d in done:
                                t = futures_map.pop(d)
                                try:
                                    result = d.result()
                                    rebuilt_funcs[0] += 1
                                    _dbg(f"RESULT OK: {t.get('name','?')} -> {result}")
                                except Exception as e:
                                    failed_funcs[0] += 1
                                    ea_hex = hex(t.get("ea", 0))
                                    _dbg(f"RESULT FAIL: {t.get('name','?')} -> {type(e).__name__}: {e}")
                                    with state_lock:
                                        state["failed"].append({
                                            "ea": ea_hex,
                                            "name": t.get("name", "?"),
                                            "error": str(e),
                                            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                                        })
                                        _save_state(state)
                        else:
                            time.sleep(0.1)  # Prevent tight spin when no futures

                console.print(f"\n[bold green]🎉 Rebuild complete! {rebuilt_funcs[0]} functions reconstructed in {language}.[/]")
                console.print(f"[dim]Failed: {failed_funcs[0]} | State saved to: {state_path}[/]")

            except KeyboardInterrupt:
                console.print("\n[bold yellow]🛑 Rebuild interrupted — saving state...[/]")
                _save_state(state)
                console.print(f"[green]State saved. Run 'rebuild' again to resume from where you left off.[/]")
                console.print()
            
        elif cmd == "autobuild":
            import subprocess, re as _re

            console.print("\n[bold bright_cyan]🏗️ AUTOBUILD — Project Assembly & Compilation[/]")
            console.print("[dim]Assembles reconstructed .txt files into a compilable CMake C++ project.[/]\n")

            # ── Resolve workspace paths ──────────────────────────────
            try:
                _ld = ida.get_log_dir()
                ws_dir = os.path.dirname(_ld) if _ld else "."
            except Exception:
                ws_dir = "."

            rebuild_dir = os.path.join(ws_dir, "rebuild")
            src_dir     = os.path.join(rebuild_dir, "src")
            include_dir = os.path.join(rebuild_dir, "include")
            build_dir   = os.path.join(rebuild_dir, "build")

            if not os.path.exists(src_dir):
                console.print(f"[red]✗ No src/ directory at {src_dir}[/]")
                console.print("[dim]Run 'rebuild' first.[/]")
                continue

            os.makedirs(include_dir, exist_ok=True)
            os.makedirs(build_dir, exist_ok=True)

            cmake_path = os.path.join(rebuild_dir, "CMakeLists.txt")
            types_h_path = os.path.join(include_dir, "types.h")
            
            # ── Resume check ─────────────────────────────────────────
            already_setup = os.path.exists(cmake_path) and os.path.exists(types_h_path)
            if already_setup:
                console.print("[bold green]⚡ Existing autobuild project found — resuming build loop.[/]")
                cpp_files = sorted([f for f in os.listdir(src_dir) if f.endswith(".cpp")])
                console.print(f"   [dim]{len(cpp_files)} source files in project[/]\n")
            else:
                # ── STEP 1: Rename .txt → .cpp ───────────────────────────
                console.print("📦 [bold]Step 1:[/] Renaming .txt → .cpp ...")
                renamed = 0
                for fn in os.listdir(src_dir):
                    if fn.endswith(".txt"):
                        old = os.path.join(src_dir, fn)
                        new = os.path.join(src_dir, fn[:-4] + ".cpp")
                        if not os.path.exists(new):
                            os.rename(old, new)
                            renamed += 1
                console.print(f"   [green]✓ Renamed {renamed} files[/]" if renamed else "   [dim]No .txt files to rename[/]")

                # ── STEP 2: Generate types.h ─────────────────────────────
                console.print("📐 [bold]Step 2:[/] Generating types.h ...")
                types_h_content = r"""#pragma once
// ═══════════════════════════════════════════════════════
//  types.h — Auto-generated stubs for IDA reconstructed code
//  This file provides type definitions that the decompiler
//  references but that aren't part of standard headers.
// ═══════════════════════════════════════════════════════

#ifdef _MSC_VER
#include <windows.h>
#include <intrin.h>
#else
// MSVC intrinsic stubs for non-MSVC compilers
#include <cstdint>
#include <cstring>
typedef int8_t    __int8;
typedef int16_t   __int16;
typedef int32_t   __int32;
typedef int64_t   __int64;
typedef uint8_t   unsigned__int8;
typedef uint16_t  unsigned__int16;
typedef uint32_t  unsigned__int32;
typedef uint64_t  unsigned__int64;
typedef void*     HANDLE;
typedef void*     HMODULE;
typedef unsigned long DWORD;
typedef int       BOOL;
typedef long      LONG;
typedef unsigned long ULONG;
typedef wchar_t   WCHAR;
typedef char*     LPSTR;
typedef const char* LPCSTR;
typedef wchar_t*  LPWSTR;
typedef const wchar_t* LPCWSTR;
typedef void*     LPVOID;
typedef unsigned char BYTE;
typedef unsigned short WORD;
#endif

// IDA decompiler integer types
typedef unsigned __int8   _BYTE;
typedef unsigned __int16  _WORD;
typedef unsigned __int32  _DWORD;
typedef unsigned __int64  _QWORD;
typedef __int8   _SBYTE;
typedef __int16  _SWORD;
typedef __int32  _SDWORD;
typedef __int64  _SQWORD;
typedef int      _BOOL4;
typedef char     _BOOL1;

// 128-bit type stub (used in SSE/SIMD code)
#ifndef __int128_DEFINED
#define __int128_DEFINED
#ifdef _MSC_VER
typedef struct { unsigned __int64 lo; unsigned __int64 hi; } __int128;
#endif
#endif

// IDA decompiler helpers
#ifndef LODWORD
#define LODWORD(x) (*((_DWORD*)&(x)))
#define HIDWORD(x) (*((_DWORD*)&(x)+1))
#define LOWORD(x)  (*((_WORD*)&(x)))
#define HIWORD(x)  (*((_WORD*)&(x)+1))
#define LOBYTE(x)  (*((_BYTE*)&(x)))
#define HIBYTE(x)  (*((_BYTE*)&(x)+1))
#define BYTE1(x)   (*((_BYTE*)&(x)+1))
#define BYTE2(x)   (*((_BYTE*)&(x)+2))
#define BYTE3(x)   (*((_BYTE*)&(x)+3))
#define BYTE4(x)   (*((_BYTE*)&(x)+4))
#define BYTE5(x)   (*((_BYTE*)&(x)+5))
#define BYTE6(x)   (*((_BYTE*)&(x)+6))
#define BYTE7(x)   (*((_BYTE*)&(x)+7))
#define WORD1(x)   (*((_WORD*)&(x)+1))
#define WORD2(x)   (*((_WORD*)&(x)+2))
#define BYTEn(x,n) (*((_BYTE*)&(x)+n))
#define WORDn(x,n) (*((_WORD*)&(x)+n))
#endif

// JUMPOUT stub (IDA decompiler artifact for unreachable code)
#ifndef JUMPOUT
#define JUMPOUT(addr) __assume(0)
#endif

// Common forward declarations (add more as needed)
// extern void __fastcall sub_XXXXX(void);
"""
                with open(types_h_path, "w", encoding="utf-8") as f:
                    f.write(types_h_content)
                console.print(f"   [green]✓ Written {types_h_path}[/]")

                # ── STEP 3: Prepend #include "types.h" to each .cpp ──────
                console.print("🔗 [bold]Step 3:[/] Adding #include \"types.h\" to source files ...")
                cpp_files = sorted([f for f in os.listdir(src_dir) if f.endswith(".cpp")])
                patched = 0
                for fn in cpp_files:
                    fpath = os.path.join(src_dir, fn)
                    with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                        content = f.read()
                    if '#include "types.h"' not in content and "#include <types.h>" not in content:
                        with open(fpath, "w", encoding="utf-8") as f:
                            f.write('#include "types.h"\n\n' + content)
                        patched += 1
                console.print(f"   [green]✓ Patched {patched}/{len(cpp_files)} files[/]")

                # ── STEP 4: Generate CMakeLists.txt ──────────────────────
                console.print("⚙️  [bold]Step 4:[/] Generating CMakeLists.txt ...")
                # Re-scan after patching
                cpp_files = sorted([f for f in os.listdir(src_dir) if f.endswith(".cpp")])
                binary_name = os.path.basename(ws_dir).replace(".", "_").replace(" ", "_") or "rebuilt_binary"

                cmake_content = f"""cmake_minimum_required(VERSION 3.15)
project({binary_name} LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Include our types header
include_directories(${{CMAKE_SOURCE_DIR}}/include)

# Gather all source files
file(GLOB_RECURSE SOURCES "src/*.cpp")

# Build as a shared library (DLL) to match the original binary
add_library(${{PROJECT_NAME}} SHARED ${{SOURCES}})

# MSVC-specific: match original compiler settings
if(MSVC)
    target_compile_options(${{PROJECT_NAME}} PRIVATE
        /W0          # Suppress warnings for reconstructed code
        /permissive  # Allow non-conforming code (IDA decomp artifacts)
        /bigobj      # Large object file support
    )
    target_compile_definitions(${{PROJECT_NAME}} PRIVATE
        _CRT_SECURE_NO_WARNINGS
        WIN32_LEAN_AND_MEAN
        NOMINMAX
    )
endif()
"""
                with open(cmake_path, "w", encoding="utf-8") as f:
                    f.write(cmake_content)
                console.print(f"   [green]✓ Written {cmake_path}[/]")
                console.print(f"   [dim]{len(cpp_files)} source files in project[/]\n")

            # ── STEP 5: AI-driven Build → Fix loop ──────────────────
            console.print("🔨 [bold]Step 5:[/] AI Build & Fix Agent\n")
            
            # Do one initial build to get the first set of errors
            console.print("   [dim]Running initial build to get error baseline...[/]")
            initial_errors = ""
            try:
                cfg_run = subprocess.run(["cmake", ".."], cwd=build_dir, capture_output=True, text=True, timeout=60)
                if cfg_run.returncode == 0:
                    bld_run = subprocess.run(["cmake", "--build", ".", "--config", "Release"], cwd=build_dir, capture_output=True, text=True, timeout=300)
                    if bld_run.returncode == 0:
                        console.print("\n[bold green]🎉 BUILD SUCCEEDED on first try![/]")
                        console.print(f"[dim]Output in: {build_dir}[/]")
                        continue
                    initial_errors = bld_run.stderr + "\n" + bld_run.stdout
                else:
                    initial_errors = cfg_run.stderr + "\n" + cfg_run.stdout
            except FileNotFoundError:
                console.print("   [red]✗ cmake not found! Install CMake and add it to PATH.[/]")
                continue
            except Exception as e:
                console.print(f"   [red]✗ Initial build failed: {e}[/]")
                continue
            
            # Filter to just error lines
            error_lines = [l for l in initial_errors.splitlines() if "error" in l.lower()]
            unique_errors = list(dict.fromkeys(error_lines))[:50]
            console.print(f"   [red]✗ {len(unique_errors)} unique errors found[/]\n")
            
            errors_for_ai = "\n".join(unique_errors[:50])
            if len(errors_for_ai) > 6000:
                errors_for_ai = errors_for_ai[:6000] + "\n... (truncated)"
            
            # Spawn a single long-running agent with full UI
            fixer = Agent(groq_client=groq, ida_client=ida, config=cfg)
            fixer.autonomous = True
            fixer.max_turns = 50
            
            # Wire up ALL event handlers like ask mode
            def _ab_on_thinking(thoughts):
                console.print(Panel(
                    Text(thoughts, style="italic"),
                    title="[bold yellow]💭 Thinking[/]",
                    border_style="yellow",
                    padding=(0, 1),
                ))
            
            def _ab_on_commands(commands):
                t = Table(box=box.ROUNDED, title="📋 Commands", title_style="bold magenta")
                t.add_column("#", style="dim", width=3)
                t.add_column("Tool", style="cyan")
                t.add_column("Params", style="white", overflow="fold", max_width=80)
                for i, c in enumerate(commands, 1):
                    if not isinstance(c, dict):
                        continue
                    params_s = json.dumps(c.get("params", {}), default=str)
                    if len(params_s) > 200:
                        params_s = params_s[:197] + "..."
                    t.add_row(str(i), c.get("tool", "?"), params_s)
                console.print(t)
            
            def _ab_on_results(results):
                console.print("\n[bold green]━━━ Results ━━━[/]")
                for r in results:
                    tool_name = r.get("tool", "?")
                    result_str = str(r.get("result", ""))
                    if len(result_str) > 1500:
                        result_str = result_str[:1500] + "\n... (truncated)"
                    console.print(f"  [cyan]{tool_name}[/] → [dim]{result_str}[/]")
                console.print("[bold green]━━━━━━━━━━━━━━━[/]\n")
            
            def _ab_on_status(msg):
                console.print(f"  [dim]{msg}[/]")
            
            def _ab_on_error(msg):
                console.print(f"  [red]✗ {msg}[/]")
            
            def _ab_on_summary(s):
                console.print(Panel(s, title="[bold bright_green]📊 Summary[/]", border_style="green"))
            
            def _ab_on_final(raw):
                console.print(Panel(str(raw)[:2000], title="[bold blue]🏁 Done[/]", border_style="blue"))
            
            fixer.on("thinking", _ab_on_thinking)
            fixer.on("commands", _ab_on_commands)
            fixer.on("results", _ab_on_results)
            fixer.on("status", _ab_on_status)
            fixer.on("error", _ab_on_error)
            fixer.on("summary", _ab_on_summary)
            fixer.on("final_answer", _ab_on_final)
            
            fix_prompt = (
                f"You are fixing a reconstructed C++ project so it compiles.\n\n"
                f"**Project layout:**\n"
                f"- Source files: {src_dir}  (133 .cpp files)\n"
                f"- Types header: {types_h_path}\n"
                f"- CMakeLists.txt: {cmake_path}\n"
                f"- Build dir: {build_dir}\n\n"
                f"**Initial build errors:**\n```\n{errors_for_ai}\n```\n\n"
                f"**Your tools:**\n"
                f"- `read_source(filename, subdir='src')` — read a .cpp file\n"
                f"- `read_source(filename, subdir='include')` — read types.h\n"
                f"- `write_source(filename, content, subdir='src')` — overwrite a .cpp\n"
                f"- `write_source(filename, content, subdir='include')` — overwrite types.h\n"
                f"- `run_command(cmd, cwd)` — run a shell command (use to rebuild!)\n\n"
                f"**Workflow:**\n"
                f"1. Read the files that have errors\n"
                f"2. Fix them (add missing types to types.h, fix syntax in .cpp files)\n"
                f"3. Run `run_command(cmd='cmake --build . --config Release', cwd='{build_dir}')` to rebuild\n"
                f"4. Read the new errors and fix them\n"
                f"5. Repeat until BUILD SUCCEEDED or no more errors\n\n"
                f"RULES:\n"
                f"- CRITICAL: DO NOT READ MORE THAN 3 FILES PER TURN. If you read 4+ files, the system will crash!\n"
                f"- Preserve original logic exactly — only fix what's needed to compile\n"
                f"- When adding types to types.h, read it first so you don't lose existing content\n"
                f"- Focus on the most common errors first (missing types, undeclared identifiers)\n"
                f"- After fixing 1-2 files, immediately run 'cmake --build . --config Release' to verify.\n"
            )
            
            fixer.chat(fix_prompt)
            
            console.print(f"\n[dim]Project at: {rebuild_dir}[/]")

        elif cmd == "userdebug":
            console.print("\n[bold magenta]🐞 Entering USERDEBUG Mode (Live State Monitoring)[/]")
            console.print("[dim]The AI will monitor registers and stack continuously until you press Ctrl+C.[/]")
            
            try:
                while True:
                    console.print("\n[magenta]Press Enter to analyze current debug state, or type a specific variable to inspect (Ctrl+C to exit)[/]")
                    db_input = session.prompt(HTML("<ansimagenta><b>debug</b></ansimagenta><ansiwhite> ❯ </ansiwhite>")).strip()
                    
                    if db_input.lower() in ("exit", "quit"):
                        break
                        
                    prompt = (
                        "USERDEBUG MODE: You are assisting the user during a live debugging session. "
                        f"The user requested: '{db_input if db_input else 'Analyze current state'}'. "
                        "Use the 'appcall' tool or any memory reading capabilities to inspect the current registers, "
                        "stack, or specific variables. Explain what is happening in the current context based on your previous "
                        "knowledge of the binary. Focus on high-level meaning (e.g., 'RAX points to the Player struct, health is 100') "
                        "If the question involves input propagation, memory copies, command execution, or suspicious buffers, "
                        "apply taint-source/sink reasoning and identify likely user-controlled values. "
                        "rather than just dumping hex values. Set done=true when you've provided the analysis."
                    )
                    
                    agent.reset()
                    agent.chat(prompt)
                    
            except KeyboardInterrupt:
                console.print("\n[bold yellow]🛑 UserDebug Mode stopped by user.[/]")
            console.print()

        elif cmd == "port":
            if not args:
                console.print("[red]Usage: port <path_to_other_idb_knowledge_dir>[/]")
                continue
                
            port_target = " ".join(args)
            console.print(f"\n[bold cyan]📦 Initiating Cross-IDB Knowledge Port from: {port_target}[/]")
            
            prompt = (
                f"KNOWLEDGE PORT MODE: I want you to read the persistent knowledge base from another analysis session located at `{port_target}`. "
                "Cross-reference those facts and structs with the current binary. If you find matching logic, apply the imported names, "
                "structs, and comments to the current IDB automatically. Set done=true when you have finished porting."
            )
            agent.reset()
            agent.chat(prompt)
            console.print()

        # ══════════════════════════════════════════════════════════
        #  NEW COMMANDS — Phase 1-5 Features
        # ══════════════════════════════════════════════════════════

        elif cmd == "gamesdk":
            console.print("\n[bold green]🎮 GAME SDK SCANNER MODE[/]")
            console.print("[dim]Scanning for entity patterns, Vector3s, and player structs...[/]")
            try:
                res = ida.execute("scan_game_entities", {"limit": 100})
                console.print(f"  [green]✓ Found {res.get('total_entity_refs')} entity references and {len(res.get('vector_candidates', []))} vectors.[/]")
                console.print(f"  [cyan]✓ SDK Header saved to: {res.get('sdk_header_path')}[/]")
            except Exception as e:
                console.print(f"[red]Error running scan_game_entities: {e}[/]")
            console.print()

        elif cmd == "exploit":
            if not args:
                console.print("[red]Usage: exploit <address> [vuln_type] [buffer_size][/]")
                continue
            ea = args[0]
            vuln_type = args[1] if len(args) > 1 else "buffer_overflow"
            buf_size = int(args[2]) if len(args) > 2 else 256
            
            console.print(f"\n[bold bright_red]☠️  AEG EXPLOIT GENERATION MODE[/]")
            console.print(f"[dim]Generating {vuln_type} template for {ea}...[/]")
            try:
                res = ida.execute("generate_exploit_template", {
                    "ea": ea, 
                    "vuln_type": vuln_type, 
                    "buffer_size": buf_size
                })
                _render_tool_result("generate_exploit_template", res)
            except Exception as e:
                console.print(f"[red]Error generating exploit: {e}[/]")
            console.print()

        elif cmd == "database":
            num_workers = 10
            if args and args[0].isdigit():
                num_workers = int(args[0])

            console.print(f"\n[bold bright_green]🗄️ DATABASE MODE — Jina AI Vectorization ({num_workers} Workers)[/]")
            console.print("[dim]Extracting context, computing embeddings with Jina-1.5b, and storing...[/]\n")

            import concurrent.futures
            import queue
            import gc
            import hashlib
            from rich.console import Group
            from rich.progress import Progress, BarColumn, TextColumn
            
            try:
                import torch
                import chromadb
                from sentence_transformers import SentenceTransformer
            except ImportError:
                console.print("[red]Missing dependencies. Please `pip install chromadb sentence-transformers torch`[/]")
                continue

            try:
                chroma_client = chromadb.PersistentClient(path=r"C:\Users\Kentl\Downloads\spotify_code_db")
                main_coll = chroma_client.get_or_create_collection(name="spotify_source")
                sum_coll = chroma_client.get_or_create_collection(name="spotify_summaries")
            except Exception as e:
                console.print(f"[red]Error: Failed to load ChromaDB ({e}).[/]")
                continue

            with console.status("[bold blue]Loading jina-code-embeddings-1.5b model..."):
                device = 'cuda' if torch.cuda.is_available() else 'cpu'
                model = SentenceTransformer('jinaai/jina-code-embeddings-1.5b', device=device, trust_remote_code=True)
                if device == 'cuda':
                    model.half()

            executor = concurrent.futures.ThreadPoolExecutor(max_workers=num_workers)
            futures_map = {}
            worker_status = {i: {"target": "Idle", "status": "Waiting...", "start": time.time()} for i in range(num_workers)}
            worker_ids = queue.Queue()
            for i in range(num_workers): worker_ids.put(i)
            
            total_funcs = [0]
            processed_funcs = [0]
            failed_funcs = [0]
            
            CHUNK_SIZE = 1024
            CHUNK_OVERLAP = 100
            BATCH_SIZE = 256

            try:
                db_count = main_coll.count()
                console.print(f"[dim]ChromaDB 'spotify_source' currently holds {db_count} chunks.[/]")
            except Exception as e:
                console.print(f"[dim]Could not query DB count: {e}[/]")

            class DatabaseDashboard:
                def __rich__(self):
                    pct = (processed_funcs[0] / total_funcs[0]) * 100 if total_funcs[0] > 0 else 0
                    prog_text = Text(f"Progress: {processed_funcs[0]:,} / {total_funcs[0]:,} processed ({pct:.2f}%) | Failed: {failed_funcs[0]}", style="bold cyan")
                    
                    t = Table(box=box.ROUNDED, title=f"[bold bright_green]🗄️ Database Workers ({num_workers} Active)[/]", width=110)
                    t.add_column("Worker", style="cyan", width=10, justify="center")
                    t.add_column("Target", style="yellow", width=25)
                    t.add_column("Elapsed", style="dim", width=8, justify="right")
                    t.add_column("Status", style="white")
                    
                    now = time.time()
                    for i in range(num_workers):
                        st = worker_status[i]
                        elapsed = f"{now - st['start']:.1f}s" if st["target"] != "Idle" else "-"
                        t.add_row(f"Worker {i+1}", st["target"], elapsed, st["status"])
                        
                    return Group(prog_text, t)

            def process_target_jina(t, wid):
                worker_status[wid].update({"target": t['name'], "status": "Fetching context...", "start": time.time()})
                try:
                    res = ida.execute("get_function_context", {"ea": t["ea"]})
                    ctx = res.get("result", res)
                    if not ctx or "error" in ctx:
                        worker_status[wid].update({"status": f"[red]Error fetching context[/]"})
                        failed_funcs[0] += 1
                        return None
                    
                    worker_status[wid].update({"status": "Parsing..."})
                    
                    info = ctx.get("info", {})
                    decomp = ctx.get("decomp", "")
                    strs = ctx.get("strings", [])
                    xrefs_from = ctx.get("xrefs_from", [])
                    
                    method_str = ", ".join([x['to_name'] for x in xrefs_from[:15]])
                    clues = ", ".join([s['value'] for s in strs[:15]])
                    summary = f"Function {info.get('name', t['name'])} at {hex(info.get('ea', t.get('ea')))}. Calls: {method_str}. Strings: {clues}."

                    content = decomp if decomp else ""
                    chunks = []
                    start = 0
                    while start < len(content):
                        end = start + CHUNK_SIZE
                        chunks.append(content[start:end])
                        start += CHUNK_SIZE - CHUNK_OVERLAP
                    
                    if not chunks:
                        chunks = [summary]
                        
                    return {
                        "file_path": info.get("name", t['name']),
                        "ea": hex(info.get("ea", t.get("ea"))),
                        "chunks": chunks,
                        "analysis": {"methods": method_str, "clues": clues},
                        "summary": summary
                    }
                except Exception as e:
                    worker_status[wid].update({"status": f"[red]Fail: {e}[/]"})
                    failed_funcs[0] += 1
                    return None

            try:
                with console.status("[cyan]Fetching function list from IDA...", spinner="dots"):
                    funcs = ida.execute("list_functions", {})
                    if isinstance(funcs, dict) and "result" in funcs: funcs = funcs["result"]
                    
                    targets_to_process = [f for f in funcs if f.get("size", 0) > 16]
                    total_funcs[0] = len(targets_to_process)
                    
                if not targets_to_process:
                    console.print("[green]No functions to process.[/green]")
                else:
                    console.print(f"[green]Found {total_funcs[0]} functions to process.[/green]")
                    
                    chunk_queue, meta_queue, id_queue = [], [], []
                    sum_text_queue, sum_meta_queue, sum_id_queue = [], [], []
                    global_chunk_count = main_coll.count()
                    
                    with Live(DatabaseDashboard(), console=console, refresh_per_second=10) as live:
                        while True:
                            if not targets_to_process and not futures_map:
                                break
                                
                            while len(futures_map) < num_workers and targets_to_process and not worker_ids.empty():
                                t = targets_to_process.pop(0)
                                wid = worker_ids.get()
                                fut = executor.submit(process_target_jina, t, wid)
                                futures_map[fut] = (t, wid)

                            if futures_map:
                                done, not_done = concurrent.futures.wait(futures_map.keys(), timeout=0.5, return_when=concurrent.futures.FIRST_COMPLETED)
                                for d in done:
                                    t, wid = futures_map.pop(d)
                                    try: 
                                        result = d.result()
                                        if result:
                                            for idx, chunk_txt in enumerate(result['chunks']):
                                                chunk_queue.append(chunk_txt)
                                                meta_queue.append({
                                                    "source": result['file_path'], 
                                                    "package": "ida_binary",
                                                    "parent_class": "None",
                                                    "chunk_idx": idx, 
                                                    "methods": result['analysis']['methods'],
                                                    "references": result['analysis']['methods'],
                                                    "clues": result['analysis']['clues']
                                                })
                                                id_queue.append(f"ch_{result['ea']}_{idx}")
                                            
                                            sum_text_queue.append(result['summary'])
                                            sum_meta_queue.append({"source": result['file_path']})
                                            sum_id_queue.append(f"sum_{hashlib.md5(result['file_path'].encode()).hexdigest()}")
                                            
                                            processed_funcs[0] += 1
                                            worker_status[wid].update({"status": "[green]✓ Queued[/]", "target": "Idle"})
                                            
                                            if len(chunk_queue) >= BATCH_SIZE:
                                                worker_status[0].update({"target": "[bold yellow]GPU[/]", "status": f"Encoding {len(chunk_queue)} chunks..."})
                                                bsz = 32 if device == 'cuda' else 4
                                                c_embs = model.encode(chunk_queue, batch_size=bsz, device=device, show_progress_bar=False).tolist()
                                                main_coll.upsert(ids=id_queue, embeddings=c_embs, documents=chunk_queue, metadatas=meta_queue)
                                                
                                                s_embs = model.encode(sum_text_queue, batch_size=bsz, device=device, show_progress_bar=False).tolist()
                                                sum_coll.upsert(ids=sum_id_queue, embeddings=s_embs, documents=sum_text_queue, metadatas=sum_meta_queue)
                                                
                                                chunk_queue, meta_queue, id_queue = [], [], []
                                                sum_text_queue, sum_meta_queue, sum_id_queue = [], [], []
                                                gc.collect()
                                                if device == 'cuda': torch.cuda.empty_cache()
                                                worker_status[0].update({"target": "Idle", "status": "Waiting..."})
                                                
                                    except Exception as e: 
                                        pass
                                    finally:
                                        worker_ids.put(wid)
                                        
                    # Outside the Live UI, flush any remaining chunks
                    if chunk_queue:
                        console.print(f"\n[bold yellow]⚙️ Finalizing embeddings for the last {len(chunk_queue)} chunks (this may take a moment)...[/]")
                        bsz = 32 if device == 'cuda' else 4
                        c_embs = model.encode(chunk_queue, batch_size=bsz, device=device, show_progress_bar=True).tolist()
                        main_coll.upsert(ids=id_queue, embeddings=c_embs, documents=chunk_queue, metadatas=meta_queue)
                        
                        s_embs = model.encode(sum_text_queue, batch_size=bsz, device=device, show_progress_bar=False).tolist()
                        sum_coll.upsert(ids=sum_id_queue, embeddings=s_embs, documents=sum_text_queue, metadatas=sum_meta_queue)
                        
                        gc.collect()
                        if device == 'cuda': torch.cuda.empty_cache()

                    console.print(f"\n[bold green]🎉 Database population complete! Processed {processed_funcs[0]} functions with jina-code-embeddings-1.5b.[/]")
            except KeyboardInterrupt:
                console.print("\n[bold yellow]🛑 Database mode stopped by user.[/]")
                executor.shutdown(wait=False)
            console.print()

        elif cmd == "schema":
            num_workers = 5
            if args and args[0].isdigit():
                num_workers = int(args[0])

            console.print(f"\n[bold bright_yellow]📡 SCHEMA RECOVERY MODE — Protocol/Serialization Analysis ({num_workers} Workers)[/]")
            console.print("[dim]Scanning for Protobuf, JSON, FlatBuffers, and custom binary protocols...[/]\n")

            import concurrent.futures
            import queue
            from rich.console import Group

            executor = concurrent.futures.ThreadPoolExecutor(max_workers=num_workers)
            futures_map = {}
            worker_status = {i: {"target": "Idle", "status": "Waiting...", "turn": 0, "start": time.time()} for i in range(num_workers)}
            worker_ids = queue.Queue()
            for i in range(num_workers): worker_ids.put(i)
            total_scanned = [0]
            schemas_found = [0]

            class SchemaDashboard:
                def __rich__(self):
                    t = Table(box=box.ROUNDED, title=f"[bold bright_yellow]📡 Schema Recovery Swarm ({num_workers} Workers)[/]", width=110)
                    t.add_column("Worker", style="cyan", width=10, justify="center")
                    t.add_column("Target", style="yellow", width=25)
                    t.add_column("Turn", style="magenta", width=6, justify="center")
                    t.add_column("Status", style="white")
                    for i in range(num_workers):
                        st = worker_status[i]
                        t.add_row(f"Worker {i+1}", st["target"], str(st["turn"]) if st["turn"] > 0 else "-", st["status"])
                    prog = Text(f"Scanned: {total_scanned[0]} | Schemas Found: {schemas_found[0]}", style="bold cyan")
                    return Group(prog, t)

            def analyze_schema_target(func_entry, wid):
                worker_status[wid].update({"target": func_entry["name"], "status": "Detecting serialization...", "turn": 0, "start": time.time()})
                worker = Agent(groq_client=groq, ida_client=ida, config=cfg)
                worker.autonomous = True
                worker.max_turns = 25
                worker.on("status", lambda msg, _w=wid: worker_status[_w].update({"status": msg}))
                worker.on("error", lambda msg, _w=wid: worker_status[_w].update({"status": f"[red]{msg}[/]"}))
                worker.on("commands", lambda cmds, _w=wid: worker_status[_w].update({"turn": worker.turn}))
                worker.on("thinking", lambda ctx, _w=wid: worker_status[_w].update({"status": "Analyzing..."}))
                worker.on("results", lambda r: None)
                worker.on("final_answer", lambda r: None)
                worker.on("summary", lambda msg, _w=wid: worker_status[_w].update({"status": "[green]✓ Done[/]"}))
                prompt = (
                    f"SCHEMA RECOVERY TARGET: Analyze `{func_entry['name']}` at `{func_entry.get('ea', 0):#x}`. "
                    "1. Use 'detect_serialization' to check if this function handles serialization. "
                    "2. If protobuf detected, use 'extract_proto_fields' to extract field numbers and types. "
                    "3. Use 'reconstruct_schema' to build the .proto file. "
                    "4. If JSON/custom detected, trace the field packing/unpacking and document the schema. "
                    "5. Use 'write_document' to save any discovered schemas. "
                    "Set done=true when analysis is complete."
                )
                try:
                    worker.chat(prompt)
                    schemas_found[0] += 1
                except Exception:
                    pass
                finally:
                    total_scanned[0] += 1
                    time.sleep(0.5)
                    worker_status[wid].update({"target": "Idle", "status": "Waiting...", "turn": 0})
                    worker_ids.put(wid)

            try:
                with console.status("[cyan]Scanning for serialization candidates...", spinner="dots"):
                    funcs = ida.execute("list_functions", {})
                    if isinstance(funcs, dict) and "result" in funcs: funcs = funcs["result"]
                    # Filter for likely serialization functions
                    candidates = [f for f in funcs if any(k in f.get("name", "").lower() for k in
                        ["serial", "parse", "proto", "json", "encode", "decode", "pack", "unpack",
                         "marshal", "unmarshal", "read", "write", "deserial", "flatbuf", "schema"])]
                    if not candidates:
                        candidates = [f for f in funcs if f.get("name", "").startswith("sub_")][:50]
                    console.print(f"[green]Found {len(candidates)} candidate functions to scan.[/]")

                with Live(SchemaDashboard(), console=console, refresh_per_second=4) as live:
                    while True:
                        if not candidates and not futures_map: break
                        while len(futures_map) < num_workers and candidates and not worker_ids.empty():
                            t = candidates.pop(0)
                            wid = worker_ids.get()
                            fut = executor.submit(analyze_schema_target, t, wid)
                            futures_map[fut] = t
                        if futures_map:
                            done_futs, _ = concurrent.futures.wait(futures_map.keys(), timeout=2.0, return_when=concurrent.futures.FIRST_COMPLETED)
                            for d in done_futs: futures_map.pop(d)
                        else:
                            time.sleep(0.1)
                console.print(f"\n[bold green]🎉 Schema recovery complete! Found {schemas_found[0]} schemas.[/]")
            except KeyboardInterrupt:
                console.print("\n[bold yellow]🛑 Schema recovery stopped by user.[/]")
                executor.shutdown(wait=False)
            console.print()

        elif cmd == "architect":
            max_turns = 200
            if args and args[0].isdigit():
                max_turns = int(args[0])
            console.print(f"\n[bold bright_blue]📐 ARCHITECT MODE — Design Documentation ({max_turns} turns)[/]")
            console.print("[dim]Generating comprehensive architecture specification...[/]\n")
            agent.reset()
            agent.autonomous = True
            agent.max_turns = max_turns
            prompt = (
                "ARCHITECT MODE: Your goal is NOT to analyze individual functions. "
                "Instead, produce a comprehensive Technical Specification of this binary's architecture. "
                "Map: (1) Thread model — how many threads, what each does, synchronization primitives "
                "(2) Module boundaries — logical subsystems and their interfaces "
                "(3) Global state — shared data structures, singletons, configuration stores "
                "(4) Data flow — how data moves from input to output through the pipeline "
                "(5) IPC/networking — protocols, message formats, connection management "
                "(6) Crypto/DRM — key material lifecycle, algorithm identification "
                "Use imports, exports, strings, and strategic decompilation of key functions. "
                "Save the final spec with write_document. Set done=true when complete."
            )
            try:
                agent.chat(prompt)
            except KeyboardInterrupt:
                console.print("\n[bold yellow]🛑 Architect mode stopped.[/]")
            console.print()

        elif cmd == "archaeology":
            console.print("\n[bold yellow]🏺 COMPILER ARCHAEOLOGY — Developer Intent Recovery[/]")
            console.print("[dim]Analyzing compiler, optimization flags, and build environment...[/]\n")
            agent.reset()
            agent.autonomous = True
            agent.max_turns = 50
            prompt = (
                "COMPILER ARCHAEOLOGY MODE: Analyze this binary to reconstruct the developer's build environment. "
                "Identify: (1) Exact compiler (MSVC version, GCC version, Clang version) from code patterns, "
                "exception handling style, and CRT signatures "
                "(2) Optimization flags (/O2 vs /Os vs /Od) from loop structures and inlining "
                "(3) Standard library version from STL container layouts and allocator patterns "
                "(4) Build configuration (Debug/Release, ASLR, CFG, stack cookies) from PE headers and security features "
                "(5) Linked libraries and their versions from version strings and export signatures "
                "Use get_bytes on the PE header, check imports for CRT DLL versions, "
                "decompile a few representative functions to analyze optimization patterns. "
                "Save findings with write_document. Set done=true when complete."
            )
            try:
                agent.chat(prompt)
            except KeyboardInterrupt:
                console.print("\n[bold yellow]🛑 Archaeology mode stopped.[/]")
            console.print()

        elif cmd == "classes":
            console.print("\n[bold magenta]🏛 C++ CLASS RECONSTRUCTION[/]")
            console.print("[dim]Scanning RTTI and vtables for class hierarchy...[/]\n")
            agent.reset()
            agent.autonomous = True
            agent.max_turns = 100
            prompt = (
                "CLASS RECONSTRUCTION MODE: Systematically reconstruct the C++ class hierarchy. "
                "1. Use scan_rtti to find all RTTI data and class names "
                "2. For each class with a vtable, use reconstruct_class to map virtual functions "
                "3. Analyze constructors to determine field layouts "
                "4. Use define_struct to create IDA structs for each class "
                "5. Build parent-child relationships and identify overridden methods "
                "6. Save a class diagram document with write_document "
                "Set done=true when the full hierarchy is mapped."
            )
            try:
                agent.chat(prompt)
            except KeyboardInterrupt:
                console.print("\n[bold yellow]🛑 Class reconstruction stopped.[/]")
            console.print()

        elif cmd == "diff":
            if not args:
                console.print("[red]Usage: diff <path_to_hash_export.json>[/]")
                console.print("[dim]First run 'export_func_hashes' on the other IDB, then pass the JSON path here.[/]")
                continue
            hash_path = " ".join(args)
            if not os.path.exists(hash_path):
                console.print(f"[red]File not found: {hash_path}[/]")
                continue
            console.print(f"\n[bold bright_cyan]🔍 BINARY DIFF MODE[/]")
            console.print(f"[dim]Comparing against: {hash_path}[/]\n")
            try:
                with open(hash_path, "r") as f:
                    other_hashes = json.load(f)
                other_by_name = {h["name"]: h for h in other_hashes}
                other_by_hash = {h["hash"]: h for h in other_hashes}
                # Get current binary hashes
                with console.status("[cyan]Hashing current binary functions...", spinner="dots"):
                    result = ida.execute("export_func_hashes", {})
                current_hashes_path = result.get("result", "")
                # Re-read to get actual data
                cur_result = ida.execute("list_functions", {})
                cur_funcs = cur_result.get("result", cur_result) if isinstance(cur_result, dict) else cur_result
                cur_by_name = {f["name"]: f for f in cur_funcs}
                # Compute diff
                new_funcs = [n for n in cur_by_name if n not in other_by_name]
                removed_funcs = [n for n in other_by_name if n not in cur_by_name]
                # For changed detection, we'd need hashes from current — use the agent
                console.print(f"[green]New functions:[/] {len(new_funcs)}")
                console.print(f"[red]Removed functions:[/] {len(removed_funcs)}")
                console.print(f"[yellow]Shared functions:[/] {len(cur_by_name) - len(new_funcs)}")
                if new_funcs:
                    console.print("\n[bold]New functions (first 20):[/]")
                    for n in new_funcs[:20]:
                        console.print(f"  [green]+[/] {n}")
                # Feed delta to agent
                agent.reset()
                agent.autonomous = True
                agent.max_turns = 50
                delta_summary = f"New: {len(new_funcs)}, Removed: {len(removed_funcs)}"
                new_list = ", ".join(new_funcs[:30])
                prompt = (
                    f"BINARY DIFF ANALYSIS: Comparing current binary against a previous version. "
                    f"Delta: {delta_summary}. "
                    f"New functions to analyze: {new_list}. "
                    "Focus on the NEW functions — decompile and analyze what changed. "
                    "Look for: security patches, new features, vulnerability fixes. "
                    "Save a diff report with write_document. Set done=true when complete."
                )
                agent.chat(prompt)
            except Exception as e:
                console.print(f"[red]Diff failed: {e}[/]")
            console.print()

        elif cmd == "whatif":
            if not rest:
                console.print("[red]Usage: whatif <scenario description>[/]")
                console.print("[dim]Example: whatif force function at 0x1400ABC to always return 1[/]")
                continue
            console.print(f"\n[bold bright_red]⚠ WHAT-IF IMPACT ANALYSIS[/]")
            agent.reset()
            agent.autonomous = True
            agent.max_turns = 50
            prompt = (
                f"IMPACT ANALYSIS MODE: The user wants to know: '{rest}'\n"
                "Perform a thorough impact audit:\n"
                "1. Identify the target function/branch\n"
                "2. Trace ALL callers (xrefs_to) recursively up to 3 levels\n"
                "3. For each caller, analyze what assumptions it makes about the return value\n"
                "4. Check for null pointer dereferences, uninitialized state, or logic bypasses\n"
                "5. Map the blast radius: which subsystems are affected?\n"
                "6. Rate the risk: Safe / Moderate / Dangerous / Critical\n"
                "7. If safe, suggest the exact patch bytes. If dangerous, explain why.\n"
                "Set done=true with a comprehensive impact report."
            )
            try:
                agent.chat(prompt)
            except KeyboardInterrupt:
                console.print("\n[bold yellow]🛑 Impact analysis stopped.[/]")
            console.print()

        elif cmd == "session":
            if args and args[0] == "clear":
                agent._session_graph = {}
                agent._save_session()
                console.print("[green]Session graph cleared.[/]")
            else:
                agent._load_session()
                graph = getattr(agent, '_session_graph', {})
                console.print(f"[cyan]Session entries:[/] {len(graph)}")
                for k, v in list(graph.items())[:20]:
                    val_str = json.dumps(v, default=str)[:80] if not isinstance(v, str) else v[:80]
                    console.print(f"  [dim]{k}:[/] {val_str}")
                if len(graph) > 20:
                    console.print(f"  [dim]... and {len(graph) - 20} more[/]")

        elif cmd == "cache":
            sub = args[0] if args else "stats"
            if not hasattr(ida, "cache_stats"):
                console.print("[yellow]Analysis cache is not available for the active IDA backend.[/]")
                continue
            if sub == "clear":
                ida.clear_cache()
                console.print("[green]Analysis cache cleared.[/]")
            else:
                console.print(Panel(
                    Syntax(json.dumps(ida.cache_stats(), indent=2, default=str), "json", theme="monokai"),
                    title="[bold cyan]Analysis Cache[/]",
                    border_style="dim",
                ))

        elif cmd == "eta":
            sub = args[0] if args else "stats"
            try:
                from .progress import ETAEstimator
                estimator = ETAEstimator(_workspace_from_ida(ida))
                if sub == "train":
                    result = estimator.train_model(min_samples=int(args[1]) if len(args) > 1 and args[1].isdigit() else 20)
                else:
                    result = estimator.stats()
                console.print(Panel(
                    Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"),
                    title="[bold cyan]ETA Predictor[/]",
                    border_style="cyan",
                ))
            except Exception as e:
                console.print(f"[red]ETA command failed: {e}[/]")

        elif cmd == "dswarm":
            sub = args[0] if args else "status"
            try:
                from .swarm import SwarmCoordinator
                backend = cfg.get("swarm_backend", "redis")
                url = cfg.get("swarm_redis_url") if backend == "redis" else cfg.get("swarm_rabbitmq_url")
                coord = SwarmCoordinator(backend=backend, connection_url=url)
            except Exception as e:
                console.print(f"[red]Distributed swarm unavailable: {e}[/]")
                continue

            if sub == "submit":
                limit = int(args[1]) if len(args) > 1 and args[1].isdigit() else 100
                with console.status("[cyan]Collecting functions for distributed swarm...", spinner="dots"):
                    funcs = ida.execute("list_functions", {})
                    funcs = funcs.get("result", funcs) if isinstance(funcs, dict) else funcs
                    targets = [f for f in funcs if str(f.get("name", "")).startswith("sub_")]
                    targets = _prioritize_targets_if_enabled(targets, ida, cfg)[:limit]
                    submitted = 0
                    for idx, target in enumerate(targets):
                        score = float(target.get("_priority_score", 0.0) or 0.0)
                        priority = max(1, int(1000 - (score * 1000))) if score else idx + 10
                        coord.submit_task("analyze_function", {
                            "ea": target.get("ea"),
                            "name": target.get("name"),
                            "mode": "freeroam",
                        }, priority=priority)
                        submitted += 1
                console.print(f"[green]Submitted {submitted} distributed task(s).[/]")

            elif sub == "worker":
                worker_id = args[1] if len(args) > 1 and not args[1].startswith("--") else f"cli-{os.getpid()}-{instance_id}"
                once = "--once" in args
                coord.register_worker(worker_id, {"mode": "freeroam", "instance": instance_id})
                console.print(f"[green]Distributed worker registered:[/] {worker_id}")
                try:
                    while True:
                        coord.heartbeat(worker_id)
                        task = coord.claim_task(worker_id)
                        if not task:
                            console.print("[dim]No task available.[/]")
                            if once:
                                break
                            time.sleep(5)
                            continue
                        payload = task.payload or {}
                        ea = payload.get("ea")
                        name = payload.get("name", f"sub_{ea:x}" if isinstance(ea, int) else str(ea))
                        console.print(f"[cyan]Claimed task {task.task_id}:[/] {name} @ {_fmt_val(ea)}")
                        worker = Agent(groq_client=groq, ida_client=ida, config=cfg, max_turns=cfg.get("distributed_worker_max_turns", 30))
                        worker.autonomous = True
                        worker.on("status", on_status)
                        worker.on("error", on_error)
                        worker.on("commands", on_commands)
                        worker.on("results", on_results)
                        worker.on("summary", on_summary)
                        worker.on("final_answer", lambda raw: None)
                        prompt = (
                            f"DISTRIBUTED SWARM TARGET: Analyze `{name}` at `{_fmt_val(ea)}`. "
                            "Decompile it, rename it if appropriate, add comments, save knowledge for important discoveries, "
                            "and write a markdown document. Set done=true when this function is complete."
                        )
                        try:
                            output = worker.chat(prompt)
                            coord.complete_task(task.task_id, {"summary": str(output)[-2000:], "name": name, "ea": ea})
                            console.print(f"[green]Completed task {task.task_id}[/]")
                        except Exception as e:
                            coord.fail_task(task.task_id, str(e))
                            console.print(f"[red]Failed task {task.task_id}: {e}[/]")
                        if once:
                            break
                except KeyboardInterrupt:
                    console.print("\n[yellow]Distributed worker stopped.[/]")

            elif sub == "status":
                stats = coord.get_stats()
                workers = coord.get_worker_status()
                panel = {
                    "tasks": stats,
                    "workers": workers,
                }
                console.print(Panel(
                    Syntax(json.dumps(panel, indent=2, default=str), "json", theme="monokai"),
                    title="[bold cyan]Distributed Swarm[/]",
                    border_style="cyan",
                ))
            else:
                console.print("[red]Usage: dswarm submit [limit] | dswarm worker [id] [--once] | dswarm status[/]")

        elif cmd == "multiagent":
            if not args:
                console.print("[red]Usage: multiagent <ea>[/]")
                continue
            try:
                from .multi_agent import AgentOrchestrator
                ea = _parse_ea(args[0])
                orch = AgentOrchestrator(groq, ida, cfg)
                with console.status("[cyan]Running specialized agents...", spinner="dots"):
                    findings = orch.analyze_function(ea)
                    report = orch.aggregate_findings(findings)
                console.print(Panel(
                    Syntax(json.dumps(report, indent=2, default=str), "json", theme="monokai"),
                    title=f"[bold cyan]Multi-Agent Findings {ea}[/]",
                    border_style="cyan",
                ))
            except Exception as e:
                console.print(f"[red]Multi-agent analysis failed: {e}[/]")

        elif cmd == "taint":
            if not args:
                console.print("[red]Usage: taint <ea|all> [limit][/]")
                continue
            try:
                from .taint import TaintTracker
                tracker = TaintTracker(
                    ida_client=ida,
                    policies=cfg.get("taint_policies", {}),
                    max_lines=cfg.get("taint_max_lines", 10000),
                )
                target = args[0].lower()
                with console.status("[cyan]Running taint scan...", spinner="dots"):
                    if target == "all":
                        limit = int(args[1]) if len(args) > 1 and args[1].isdigit() else int(cfg.get("taint_max_functions", 100))
                        funcs = ida.execute("list_functions", {"limit": limit})
                        funcs = funcs.get("result", funcs) if isinstance(funcs, dict) else funcs
                        tracker.analyze_binary(funcs, limit=limit)
                    else:
                        ea = _parse_ea(args[0])
                        result = ida.execute("decompile", {"ea": ea})
                        decomp = result.get("result", result) if isinstance(result, dict) else result
                        tracker.analyze_function(ea, str(decomp))
                report = tracker.generate_report()
                console.print(Panel(
                    Syntax(report, "markdown", theme="monokai"),
                    title="[bold cyan]Taint Analysis[/]",
                    border_style="red" if tracker.get_risk_summary().get("critical") else "cyan",
                ))
            except Exception as e:
                console.print(f"[red]Taint analysis failed: {e}[/]")

        elif cmd == "correlate":
            sub = args[0] if args else "stats"
            try:
                from .correlation import FunctionCorrelationStore
                store = FunctionCorrelationStore(_workspace_from_ida(ida))
                if sub == "import":
                    if len(args) < 2:
                        console.print("[red]Usage: correlate import <hash_export.json> [binary_id][/]")
                        continue
                    result = store.import_export(args[1], args[2] if len(args) > 2 else None)
                elif sub == "match":
                    if len(args) < 2:
                        console.print("[red]Usage: correlate match <ea|name|hash> [threshold][/]")
                        continue
                    threshold = float(args[2]) if len(args) > 2 else float(cfg.get("similarity_threshold", 0.45))
                    result = store.match(args[1], threshold=threshold)
                elif sub == "clusters":
                    threshold = float(args[1]) if len(args) > 1 else float(cfg.get("cluster_threshold", 0.75))
                    result = store.clusters(threshold=threshold)
                elif sub == "graph":
                    threshold = float(args[1]) if len(args) > 1 else float(cfg.get("cluster_threshold", 0.75))
                    result = {"mermaid": store.mermaid(threshold=threshold)}
                elif sub == "stats":
                    result = store.stats()
                else:
                    console.print("[red]Usage: correlate import|match|clusters|graph|stats[/]")
                    continue
                console.print(Panel(
                    Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"),
                    title="[bold cyan]Cross-Binary Correlation[/]",
                    border_style="cyan",
                ))
            except Exception as e:
                console.print(f"[red]Correlation command failed: {e}[/]")

        elif cmd in ("crypto", "anti", "r2", "llvm", "fused", "similar", "audit"):
            tool_params = {}
            if cmd in ("llvm", "fused", "similar"):
                if not args:
                    console.print(f"[red]Usage: {cmd} <ea>[/]")
                    continue
                tool_params["ea"] = _parse_ea(args[0])
            tool_name = {
                "crypto": "generate_crypto_report",
                "anti": "detect_anti_analysis",
                "r2": "generate_r2_script",
                "llvm": "export_to_llvm_ir",
                "fused": "decompile_fused",
                "similar": "find_similar_functions",
                "audit": "verify_audit_chain",
            }[cmd]
            with console.status(f"[cyan]Executing {tool_name}...", spinner="dots"):
                try:
                    result = ida.execute(tool_name, tool_params)
                    _render_tool_result(tool_name, result.get("result", result) if isinstance(result, dict) else result)
                except Exception as e:
                    console.print(f"[red]Error: {e}[/]")

        elif cmd == "vc":
            sub = args[0] if args else "log"
            try:
                log_dir = ida.get_log_dir()
                workspace = os.path.dirname(log_dir) if log_dir else "."
                from .versioning import IDBVersionControl
                vc = IDBVersionControl(workspace)
            except Exception as e:
                console.print(f"[red]Version control unavailable: {e}[/]")
                continue

            try:
                if sub == "commit":
                    message = " ".join(args[1:]) or "manual snapshot"
                    commit_id = vc.commit(message, ida_client=ida, author=cfg.get("collaborative_user_id") or "agent")
                    console.print(f"[green]Snapshot committed:[/] {commit_id}")
                elif sub == "log":
                    rows = vc.log(limit=int(args[1]) if len(args) > 1 and args[1].isdigit() else 20)
                    table = Table(box=box.ROUNDED, title="Version Log")
                    table.add_column("Commit", style="cyan")
                    table.add_column("Time", style="dim")
                    table.add_column("Author", style="yellow")
                    table.add_column("Changes", justify="right")
                    table.add_column("Message")
                    for row in rows:
                        table.add_row(
                            row.get("commit_id", ""),
                            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row.get("timestamp", 0))),
                            row.get("author", ""),
                            str(len(row.get("changes", []))),
                            row.get("message", ""),
                        )
                    console.print(table)
                elif sub == "diff":
                    if len(args) < 2:
                        console.print("[red]Usage: vc diff <commit1> [commit2][/]")
                        continue
                    diff = vc.diff(args[1], args[2] if len(args) > 2 else None)
                    console.print(Panel(Syntax(json.dumps(diff, indent=2, default=str), "json", theme="monokai"), title="Version Diff"))
                elif sub == "rollback":
                    if len(args) < 2:
                        console.print("[red]Usage: vc rollback <commit> [--apply] [--field name,type,comment] [--ea <addr>][/]")
                        continue
                    apply_changes = "--apply" in args
                    if apply_changes and not Confirm.ask("[yellow]Apply rollback mutations to IDA now?[/]", default=False):
                        continue
                    fields = None
                    addresses = None
                    if "--field" in args:
                        idx = args.index("--field")
                        if idx + 1 < len(args):
                            fields = [f.strip() for f in args[idx + 1].split(",") if f.strip()]
                    if "--ea" in args:
                        idx = args.index("--ea")
                        if idx + 1 < len(args):
                            addresses = [_parse_ea(args[idx + 1])]
                    result = vc.rollback(args[1], ida_client=ida, apply=apply_changes, fields=fields, addresses=addresses)
                    console.print(Panel(Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"), title="Rollback Plan"))
                elif sub == "snapshots":
                    rows = vc.list_snapshots(limit=int(args[1]) if len(args) > 1 and args[1].isdigit() else 50)
                    table = Table(box=box.ROUNDED, title="Snapshots")
                    table.add_column("Commit", style="cyan")
                    table.add_column("Time", style="dim")
                    table.add_column("Branch", style="yellow")
                    table.add_column("Changes", justify="right")
                    table.add_column("Size", justify="right")
                    table.add_column("Checksum")
                    table.add_column("Message")
                    for row in rows:
                        table.add_row(
                            row.get("commit_id", ""),
                            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row.get("timestamp", 0))),
                            row.get("branch", ""),
                            str(row.get("changes", 0)),
                            str(row.get("size", 0)),
                            (row.get("checksum") or "")[:12],
                            row.get("message", ""),
                        )
                    console.print(table)
                elif sub == "verify":
                    result = vc.verify_snapshot(args[1] if len(args) > 1 else None)
                    console.print(Panel(Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"), title="Snapshot Integrity"))
                elif sub == "prune":
                    max_count = int(cfg.get("snapshot_max_count", 50))
                    max_age = int(cfg.get("snapshot_max_age_days", 30))
                    if len(args) > 1 and args[1].isdigit():
                        max_count = int(args[1])
                    if len(args) > 2 and args[2].isdigit():
                        max_age = int(args[2])
                    if not Confirm.ask(f"[yellow]Prune snapshots beyond {max_count} entries or {max_age} days?[/]", default=False):
                        continue
                    result = vc.prune_snapshots(max_count=max_count, max_age_days=max_age)
                    console.print(Panel(Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"), title="Snapshot Prune"))
                elif sub == "blame":
                    if len(args) < 2:
                        console.print("[red]Usage: vc blame <ea>[/]")
                        continue
                    result = vc.blame(_parse_ea(args[1]))
                    console.print(Panel(Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"), title="Blame"))
                elif sub == "branch":
                    if len(args) < 2:
                        console.print("[red]Usage: vc branch <name>[/]")
                        continue
                    console.print(f"[green]Created branch:[/] {vc.create_branch(args[1])}")
                elif sub == "checkout":
                    if len(args) < 2:
                        console.print("[red]Usage: vc checkout <name>[/]")
                        continue
                    console.print(f"[green]Checked out branch:[/] {vc.checkout_branch(args[1])}")
                elif sub == "tag":
                    if len(args) < 2:
                        console.print("[red]Usage: vc tag <name> [commit][/]")
                        continue
                    console.print(f"[green]Created tag:[/] {vc.tag(args[1], args[2] if len(args) > 2 else None)}")
                else:
                    console.print("[red]Usage: vc commit|log|diff|rollback|snapshots|verify|prune|blame|branch|checkout|tag[/]")
            except Exception as e:
                console.print(f"[red]Version command failed: {e}[/]")

        elif cmd == "collab":
            sub = args[0] if args else "presence"
            try:
                from .collaborative import CollaborativeSession
                sess = CollaborativeSession(
                    _workspace_from_ida(ida),
                    db_url=cfg.get("collaborative_db_url"),
                    user_id=cfg.get("collaborative_user_id") or f"cli-{instance_id}",
                    permissions=cfg.get("collaborative_permissions", "read-write"),
                    auth_required=cfg.get("collaborative_auth_required", False),
                    auth_token=cfg.get("collaborative_auth_token") or os.environ.get("IDA_AI_COLLAB_TOKEN"),
                    auth_tokens=cfg.get("collaborative_auth_tokens", {}),
                )
                sess.heartbeat()
            except Exception as e:
                console.print(f"[red]Collaboration unavailable: {e}[/]")
                continue

            try:
                if sub == "presence":
                    console.print(Panel(
                        Syntax(json.dumps(sess.get_presence(), indent=2, default=str), "json", theme="monokai"),
                        title="[bold cyan]Presence[/]",
                        border_style="cyan",
                    ))
                elif sub == "auth":
                    result = sess.authenticate()
                    console.print(Panel(Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"), title="Collaboration Auth"))
                elif sub == "comment":
                    if len(args) < 3:
                        console.print("[red]Usage: collab comment <resource_id> <text>[/]")
                        continue
                    result = sess.add_comment(args[1], " ".join(args[2:]))
                    console.print(Panel(Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"), title="Comment Added"))
                elif sub == "comments":
                    if len(args) < 2:
                        console.print("[red]Usage: collab comments <resource_id>[/]")
                        continue
                    result = sess.list_comments(args[1])
                    console.print(Panel(Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"), title="Comments"))
                elif sub == "change":
                    if len(args) < 4:
                        console.print("[red]Usage: collab change <resource_id> <field> <value> [base_version][/]")
                        continue
                    base_version = int(args[-1]) if len(args) > 4 and args[-1].isdigit() else None
                    value_tokens = args[3:-1] if base_version is not None else args[3:]
                    result = sess.apply_change(args[1], args[2], " ".join(value_tokens), base_version=base_version)
                    console.print(Panel(Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"), title="Change Applied"))
                elif sub == "conflicts":
                    result = sess.get_conflicts()
                    console.print(Panel(Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"), title="Conflicts"))
                elif sub == "export":
                    output = args[1] if len(args) > 1 else os.path.join(_workspace_from_ida(ida), "collaboration_export.json")
                    with open(output, "w", encoding="utf-8") as fh:
                        json.dump(sess.export_state(), fh, indent=2, default=str)
                    console.print(f"[green]Collaboration state exported:[/] {output}")
                else:
                    console.print("[red]Usage: collab presence|auth|comment|comments|change|conflicts|export[/]")
            except Exception as e:
                console.print(f"[red]Collaboration command failed: {e}[/]")

        elif cmd == "export_docs":
            try:
                log_dir = ida.get_log_dir()
                workspace = os.path.dirname(log_dir) if log_dir else "."
                from .docs_export import DocumentationExporter
                exporter = DocumentationExporter(workspace)
                result = exporter.generate_mkdocs(build=("--build" in args) or bool(cfg.get("docs_export_build")))
                console.print(Panel(
                    Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"),
                    title="[bold cyan]Documentation Export[/]",
                    border_style="cyan",
                ))
            except Exception as e:
                console.print(f"[red]Documentation export failed: {e}[/]")

        elif cmd == "sandbox":
            if not args:
                console.print("[red]Usage: sandbox <python_file> [--run][/]")
                continue
            path = args[0]
            dry_run = "--run" not in args
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    code = fh.read()
                log_dir = ida.get_log_dir()
                workspace = os.path.dirname(log_dir) if log_dir else "."
                from .sandbox import Sandbox
                sandbox = Sandbox(
                    workspace,
                    backend=cfg.get("sandbox_backend", "restrictedpython"),
                    timeout=int(cfg.get("sandbox_timeout", 5)),
                )
                result = sandbox.run(code, language="python", dry_run=dry_run)
                console.print(Panel(
                    Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"),
                    title="[bold cyan]Sandbox Result[/]",
                    border_style="cyan" if result.get("safe") else "red",
                ))
            except Exception as e:
                console.print(f"[red]Sandbox failed: {e}[/]")

        elif cmd == "query":
            # Natural language query mode — searches KB first, falls back to agent
            from .query import QueryHistory, parse_query_filters
            qhist = QueryHistory(_workspace_from_ida(ida), max_items=cfg.get("query_history_limit", 500))

            if args and args[0] == "history":
                table = Table(box=box.ROUNDED, title="Query History")
                table.add_column("Time", style="dim")
                table.add_column("Results", justify="right")
                table.add_column("Query")
                table.add_column("Filters")
                limit = int(args[1]) if len(args) > 1 and args[1].isdigit() else 20
                for item in qhist.list(limit=limit):
                    table.add_row(
                        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(item.get("timestamp", 0))),
                        str(item.get("result_count", 0)),
                        item.get("query", ""),
                        json.dumps(item.get("filters", {})),
                    )
                console.print(table)
                continue

            if args and args[0] == "suggest":
                prefix = " ".join(args[1:])
                suggestions = qhist.suggest(prefix)
                if not suggestions:
                    console.print("[dim]No suggestions yet.[/]")
                for suggestion in suggestions:
                    console.print(f"  [cyan]{suggestion}[/]")
                continue

            nl_query, query_filters = parse_query_filters(args)
            if not nl_query:
                nl_query = rest.strip()
            if not nl_query:
                console.print("[red]Usage: query <natural language description>[/]")
                console.print("[dim]Example: query find all functions that write to the registry[/]")
                console.print("[dim]Filters: topic:<name> contains:<text>. Utilities: query history, query suggest <prefix>[/]")
                continue

            console.print(f"[cyan]🔍 Natural language query:[/] {nl_query}")

            # Step 1: semantic search in knowledge base
            kb_results = []
            try:
                result = ida.execute("search_knowledge", {
                    "query": nl_query,
                    "n_results": 10,
                    "structured": True,
                    "filters": query_filters,
                })
                kb_results = result.get("result", []) if isinstance(result, dict) else []
                if kb_results:
                    if isinstance(kb_results, str):
                        kb_results = [{"document": line, "topic": "", "score": ""} for line in kb_results.splitlines() if line.strip()]
                    console.print(f"[green]Knowledge base results ({len(kb_results)}):[/]")
                    tbl = Table(show_header=True, box=box.ROUNDED)
                    tbl.add_column("Topic", style="cyan")
                    tbl.add_column("Relevance", style="yellow")
                    tbl.add_column("Summary")
                    for r in kb_results[:10]:
                        if isinstance(r, dict):
                            name = r.get("topic", r.get("name", r.get("id", "unknown")))
                            score = r.get("score", r.get("distance", 0))
                            summary = r.get("summary", r.get("document", ""))[:80]
                            score_str = f"{score:.3f}" if isinstance(score, float) else str(score)
                            tbl.add_row(name, score_str, summary)
                    console.print(tbl)
                else:
                    console.print("[dim]No results in knowledge base. Running agent query...[/]")
            except Exception as e:
                console.print(f"[dim]Knowledge base search failed ({e}), running agent query...[/]")

            qhist.add(nl_query, filters=query_filters, result_count=len(kb_results) if isinstance(kb_results, list) else 0)

            # Step 2: if KB had nothing, ask the agent directly
            if not kb_results:
                try:
                    q_agent = Agent(groq, ida, max_turns=cfg["max_auto_turns"], config=cfg)
                    q_agent.autonomous = True
                    q_agent.on("thinking", on_thinking)
                    q_agent.on("commands", on_commands)
                    q_agent.on("results", on_results)
                    q_agent.on("summary", on_summary)
                    q_agent.on("final_answer", on_final_answer)
                    q_agent.on("status", on_status)
                    q_agent.on("error", on_error)
                    console.print("[dim]Asking agent...[/]")
                    q_agent.chat(nl_query)
                except KeyboardInterrupt:
                    console.print("\n[bold yellow]🛑 Query stopped by user (Ctrl+C).[/]")
                except Exception as e:
                    console.print(f"[red]Agent query failed: {e}[/]")
            console.print()

        elif cmd == "embed":
            sub = args[0] if args else "stats"
            try:
                from .embeddings import HybridKnowledgeIndex, TrainingDataPipeline
                from .query import parse_query_filters
                workspace = _workspace_from_ida(ida)
                index = HybridKnowledgeIndex(
                    workspace,
                    collection_name=cfg.get("hybrid_search_collection", "knowledge"),
                    model_name=cfg.get("embedding_model"),
                )
                if sub == "stats":
                    result = index.stats()
                elif sub == "index":
                    knowledge_path = os.path.join(workspace, "knowledge.json")
                    data = {}
                    if os.path.exists(knowledge_path):
                        with open(knowledge_path, "r", encoding="utf-8", errors="replace") as fh:
                            data = json.load(fh)
                    count = 0
                    for topic, entries in (data or {}).items():
                        if not isinstance(entries, list):
                            entries = [entries]
                        for idx, entry in enumerate(entries):
                            index.add(f"{topic}:{idx}", str(entry), {"topic": topic})
                            count += 1
                    result = {"indexed": count, "workspace": workspace, "stats": index.stats()}
                elif sub == "search":
                    query, filters = parse_query_filters(args[1:])
                    if not query:
                        console.print("[red]Usage: embed search <query> [topic:x] [contains:y] [arch:x64][/]")
                        continue
                    result = index.search(query, limit=10, filters=filters)
                elif sub == "export_training":
                    result = TrainingDataPipeline(workspace).collect_from_sessions()
                else:
                    console.print("[red]Usage: embed stats|index|search|export_training[/]")
                    continue
                console.print(Panel(
                    Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"),
                    title="[bold cyan]Embeddings[/]",
                    border_style="cyan",
                ))
            except Exception as e:
                console.print(f"[red]Embedding command failed: {e}[/]")

        elif cmd == "record":
            # Toggle session recording on/off
            if getattr(agent, '_recording', False):
                path = agent.stop_recording()
                if path:
                    console.print(f"[green]✓ Recording saved:[/] {path}")
                else:
                    console.print("[yellow]Recording stopped (no sessions directory available).[/]")
            else:
                session_name = args[0] if args else None
                agent.start_recording(session_name=session_name)
                sid = agent._session_record["session_id"]
                name = agent._session_record["name"]
                console.print(f"[green]● Recording started[/] — session [cyan]{name}[/] (id: {sid})")
                console.print("[dim]Run 'record' again to stop and save.[/]")

        elif cmd == "export_session":
            if len(args) < 2:
                console.print("[red]Usage: export_session <session_file> <output.jsonl|output.json>[/]")
                continue
            try:
                from .session_export import export_training_jsonl, export_share_bundle
                session_path = args[0]
                output_path = args[1]
                if output_path.lower().endswith(".jsonl"):
                    result = export_training_jsonl(session_path, output_path, privacy=True)
                else:
                    result = export_share_bundle(session_path, output_path, privacy=True)
                console.print(Panel(
                    Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"),
                    title="[bold cyan]Session Export[/]",
                    border_style="cyan",
                ))
            except Exception as e:
                console.print(f"[red]Session export failed: {e}[/]")

        elif cmd == "replay":
            # Replay a recorded session file
            if not args:
                console.print("[red]Usage: replay <session_file>[/]")
                console.print("[dim]Accepts .json or .json.gz session files.[/]")
                continue
            session_path = " ".join(args)
            if not os.path.exists(session_path):
                console.print(f"[red]Session file not found: {session_path}[/]")
                continue
            try:
                import gzip as _gzip
                if session_path.endswith('.gz'):
                    with _gzip.open(session_path, 'rt') as f:
                        replay_session = json.load(f)
                else:
                    with open(session_path, 'r') as f:
                        replay_session = json.load(f)

                turns = replay_session.get('turns', [])
                console.print(f"[cyan]Replaying session:[/] {replay_session.get('name', 'unknown')} ({len(turns)} turns)")
                started = replay_session.get('started_at', 0)
                console.print(f"[dim]Recorded at: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(started))}[/]")

                for i, turn in enumerate(turns):
                    console.print(f"\n[bold cyan]Turn {turn.get('turn', i + 1)}:[/]")
                    cmds = turn.get('commands', [])
                    if cmds:
                        cmds_preview = json.dumps(cmds[:3], indent=2, default=str)[:200]
                        console.print(f"  [dim]Commands:[/] {cmds_preview}")
                    preview = turn.get('response_preview', '')
                    if preview:
                        console.print(f"  [dim]{preview[:200]}[/]")
                    try:
                        session.prompt(HTML("  <ansiyellow><b>Enter</b></ansiyellow><ansiwhite> for next turn (Ctrl+C to stop)...</ansiwhite>"))
                    except KeyboardInterrupt:
                        console.print("\n[yellow]Replay stopped.[/]")
                        break
            except KeyboardInterrupt:
                console.print("[yellow]Replay stopped.[/]")
            except Exception as e:
                console.print(f"[red]Replay error: {e}[/]")
            console.print()

        else:
            # Treat any unrecognized input as an agent question
            console.print()
            try:
                agent.chat(raw_input)
            except KeyboardInterrupt:
                console.print("\n[bold yellow]🛑 Agent stopped by user (Ctrl+C).[/]")
            console.print()
