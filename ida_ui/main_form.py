"""
Main IDA-AI Plugin Form — full-featured dockable chat interface.
All modes from cli.py are accessible here.
"""
import sys
import os
import json
import threading
import traceback

import idaapi
import ida_kernwin

try:
    from PyQt5 import QtWidgets, QtGui, QtCore
except ImportError:
    try:
        from PySide6 import QtWidgets, QtGui, QtCore
    except ImportError:
        from PySide2 import QtWidgets, QtGui, QtCore

# Add project to path
plugin_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if plugin_dir not in sys.path:
    sys.path.insert(0, plugin_dir)

from ida_ai.config import load_config
from ida_ai.groq_client import GroqClient
from ida_ai.ida_client import IDAClient
from ida_ai.agent import Agent
from .signals import WorkerSignals

# Attempt to ensure ida_server is running
try:
    import ida_server
except ImportError:
    pass

STYLE_CHAT = """
QTextBrowser {
    background-color: #1a1a2e;
    color: #d4d4d4;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 10pt;
    padding: 8px;
    border: 1px solid #16213e;
    border-radius: 4px;
}
"""

STYLE_INPUT = """
QLineEdit {
    background-color: #16213e;
    color: #e0e0e0;
    border: 1px solid #0f3460;
    border-radius: 4px;
    padding: 6px;
    font-family: Consolas, monospace;
    font-size: 10pt;
}
QLineEdit:focus {
    border: 1px solid #e94560;
}
"""

STYLE_SEND = """
QPushButton {
    background-color: #e94560;
    color: white;
    border: none;
    padding: 6px 18px;
    border-radius: 4px;
    font-weight: bold;
}
QPushButton:hover { background-color: #ff6b6b; }
QPushButton:disabled { background-color: #333; color: #666; }
"""

STYLE_BTN = """
QPushButton {
    background-color: #16213e;
    color: #d4d4d4;
    border: 1px solid #0f3460;
    padding: 4px 10px;
    border-radius: 3px;
    font-size: 9pt;
}
QPushButton:hover { background-color: #0f3460; border-color: #e94560; }
QPushButton:disabled { color: #555; }
"""

STYLE_COMBO = """
QComboBox {
    background-color: #16213e;
    color: #d4d4d4;
    border: 1px solid #0f3460;
    padding: 4px 8px;
    border-radius: 3px;
    font-size: 9pt;
}
QComboBox::drop-down { border: none; }
QComboBox QAbstractItemView {
    background-color: #1a1a2e;
    color: #d4d4d4;
    selection-background-color: #e94560;
}
"""

HELP_HTML = """
<b style='color:#e94560;'>━━━ REAPER — IDA-AI Suite ━━━</b><br>
<b style='color:#4EC9B0;'>Agent Modes:</b><br>
&nbsp;&nbsp;<b>ask</b> &lt;question&gt; — Ask the AI anything<br>
&nbsp;&nbsp;<b>hunter</b> — Vulnerability scouting loop<br>
&nbsp;&nbsp;<b>freeroam</b> [N] — Swarm documentation (N workers)<br>
&nbsp;&nbsp;<b>rebuild</b> [N] [lang] — Source reconstruction swarm<br>
&nbsp;&nbsp;<b>schema</b> [N] — Protocol/schema recovery swarm<br>
&nbsp;&nbsp;<b>architect</b> [turns] — Architecture specification<br>
&nbsp;&nbsp;<b>archaeology</b> — Compiler forensics<br>
&nbsp;&nbsp;<b>classes</b> — C++ RTTI class reconstruction<br>
&nbsp;&nbsp;<b>diff</b> &lt;path&gt; — Binary diff analysis<br>
&nbsp;&nbsp;<b>whatif</b> &lt;scenario&gt; — Impact analysis<br>
&nbsp;&nbsp;<b>port</b> &lt;path&gt; — Cross-IDB knowledge porting<br>
&nbsp;&nbsp;<b>userdebug</b> [query] — Live debugging assistant<br>
<br>
<b style='color:#4EC9B0;'>Advanced Tools:</b><br>
&nbsp;&nbsp;<b>sanitize</b> [ea] — Rewrite decompiler output to clean C<br>
&nbsp;&nbsp;<b>simd</b> [ea] — Lift SIMD/SSE/AVX to readable math<br>
&nbsp;&nbsp;<b>jni</b> — Map JNI native stubs to Java signatures<br>
&nbsp;&nbsp;<b>exploit</b> &lt;target&gt; — Generate pwntools exploit skeleton<br>
&nbsp;&nbsp;<b>bypass</b> — Neutralize anti-debug/anti-analysis checks<br>
&nbsp;&nbsp;<b>strings_cluster</b> — AI-categorize all strings by type<br>
&nbsp;&nbsp;<b>yara</b> [target] — Generate YARA rules &amp; Capa signatures<br>
&nbsp;&nbsp;<b>progress</b> — RE progress dashboard (coverage/hotspots)<br>
<br>
<b style='color:#4EC9B0;'>Direct IDA:</b><br>
&nbsp;&nbsp;<b>decomp</b> &lt;ea&gt; | <b>xrefs_to</b> &lt;ea&gt; | <b>xrefs_from</b> &lt;ea&gt;<br>
&nbsp;&nbsp;<b>strings</b> &lt;ea&gt; | <b>funcs</b> [filter] | <b>context</b> &lt;ea&gt;<br>
&nbsp;&nbsp;<b>imports</b> | <b>exports</b> | <b>segments</b><br>
&nbsp;&nbsp;<b>rename</b> &lt;ea&gt; &lt;name&gt; | <b>patch</b> &lt;ea&gt; &lt;hex&gt;<br>
<br>
<b style='color:#4EC9B0;'>Session:</b><br>
&nbsp;&nbsp;<b>reset</b> | <b>resume</b> | <b>auto</b> | <b>status</b> | <b>history</b> | <b>session</b> | <b>help</b><br>
<br>
<b style='color:#4EC9B0;'>Tabs:</b> 🔍 Search (semantic/vector) | 🕸 Graph (knowledge graph) | 🎤 Voice<br>
"""


class IdaAiPluginForm(ida_kernwin.PluginForm):
    def __init__(self):
        super(IdaAiPluginForm, self).__init__()
        self.config = load_config()

        # Start server if needed
        try:
            ida_server.start_server(
                self.config.get("ida_server_host", "127.0.0.1"),
                self.config.get("ida_server_port", 13370)
            )
        except Exception:
            pass

        self.groq = GroqClient(
            keys=self.config.get("groq_api_keys", []),
            model=self.config.get("model", "meta-llama/llama-4-scout-17b-16e-instruct"),
            url=self.config.get("groq_url", "https://api.groq.com/openai/v1/chat/completions"),
            max_tokens=self.config.get("max_tokens", 8192),
            temperature=self.config.get("temperature", 0.3),
            samba_keys=self.config.get("samba_api_keys", []),
            samba_models=self.config.get("samba_models", []),
            wisgate_keys=self.config.get("wisgate_api_keys", []),
            openrouter_keys=self.config.get("openrouter_api_keys", []),
            provider_order=self.config.get("provider_order", ["openrouter", "groq", "wisgate", "samba"]),
        )
        self.ida = IDAClient(
            host=self.config.get("ida_server_host", "127.0.0.1"),
            port=self.config.get("ida_server_port", 13370)
        )
        self.agent = Agent(self.groq, self.ida, max_turns=self.config.get("max_auto_turns", 300))
        self.agent.autonomous = self.config.get("autonomous_mode", True)

        self.agent_thread = None
        self._cancel_event = threading.Event()
        self.signals = WorkerSignals()

        # Connect signals
        self.signals.thinking.connect(self._on_thinking)
        self.signals.commands.connect(self._on_commands)
        self.signals.results.connect(self._on_results)
        self.signals.summary.connect(self._on_summary)
        self.signals.final_answer.connect(self._on_final_answer)
        self.signals.status.connect(self._on_status)
        self.signals.error.connect(self._on_error)
        self.signals.done.connect(self._on_done)
        self.signals.swarm_update.connect(self._on_swarm_update)
        self.signals.swarm_progress.connect(self._on_swarm_progress)

        # Wire agent callbacks
        self.agent.on("thinking", self.signals.thinking.emit)
        self.agent.on("commands", self.signals.commands.emit)
        self.agent.on("results", self.signals.results.emit)
        self.agent.on("summary", self.signals.summary.emit)
        self.agent.on("final_answer", self.signals.final_answer.emit)
        self.agent.on("status", self.signals.status.emit)
        self.agent.on("error", self.signals.error.emit)
        self.groq.set_event_handler(
            lambda lvl, msg: self.signals.error.emit(msg) if lvl == "error" else self.signals.status.emit(msg)
        )

    def OnCreate(self, form):
        self.parent = self.FormToPyQtWidget(form)
        root = QtWidgets.QVBoxLayout()
        root.setContentsMargins(4, 4, 4, 4)
        root.setSpacing(4)

        # ── Tabbed interface ──
        self.tabs = QtWidgets.QTabWidget()
        self.tabs.setStyleSheet(
            "QTabWidget::pane { border: 1px solid #16213e; background: #1a1a2e; }"
            "QTabBar::tab { background: #16213e; color: #d4d4d4; padding: 6px 14px; "
            "border: 1px solid #0f3460; margin-right: 2px; }"
            "QTabBar::tab:selected { background: #0f3460; border-bottom: 2px solid #e94560; }"
            "QTabBar::tab:hover { background: #0f3460; }"
        )

        # Tab 1: Chat
        chat_widget = QtWidgets.QWidget()
        chat_layout = QtWidgets.QVBoxLayout(chat_widget)
        chat_layout.setContentsMargins(2, 2, 2, 2)
        self.chat = QtWidgets.QTextBrowser()
        self.chat.setOpenExternalLinks(True)
        self.chat.setStyleSheet(STYLE_CHAT)
        chat_layout.addWidget(self.chat)
        self.tabs.addTab(chat_widget, "💬 Chat")

        # Tab 2: Semantic Search
        try:
            from .semantic_search import SemanticSearchWidget
            self.search_widget = SemanticSearchWidget(self.ida)
            self.tabs.addTab(self.search_widget, "🔍 Search")
        except Exception:
            pass

        # Tab 3: Knowledge Graph
        try:
            from .knowledge_graph import KnowledgeGraphWidget
            self.graph_widget = KnowledgeGraphWidget(self.ida)
            self.graph_widget.action_requested.connect(self._on_graph_action)
            self.tabs.addTab(self.graph_widget, "🕸 Graph")
        except Exception:
            pass

        root.addWidget(self.tabs, stretch=1)

        # ── Swarm status bar (hidden by default) ──
        self.swarm_label = QtWidgets.QLabel("")
        self.swarm_label.setStyleSheet("color: #e94560; font-size: 9pt; padding: 2px;")
        self.swarm_label.setVisible(False)
        root.addWidget(self.swarm_label)

        # ── Input row ──
        inp_row = QtWidgets.QHBoxLayout()

        # Voice button
        try:
            from .voice import VoiceButton
            self.voice_btn = VoiceButton(self.send_message)
            inp_row.addWidget(self.voice_btn)
        except Exception:
            pass

        self.input_field = QtWidgets.QLineEdit()
        self.input_field.setPlaceholderText("Type command or question... (type 'help' for all commands)")
        self.input_field.returnPressed.connect(self._on_send)
        self.input_field.setStyleSheet(STYLE_INPUT)
        inp_row.addWidget(self.input_field)

        self.send_btn = QtWidgets.QPushButton("Send")
        self.send_btn.clicked.connect(self._on_send)
        self.send_btn.setStyleSheet(STYLE_SEND)
        inp_row.addWidget(self.send_btn)

        self.stop_btn = QtWidgets.QPushButton("⛔ Stop")
        self.stop_btn.setStyleSheet(
            "QPushButton { background-color: #8B0000; color: white; border: none; "
            "padding: 6px 14px; border-radius: 4px; font-weight: bold; } "
            "QPushButton:hover { background-color: #B22222; }"
        )
        self.stop_btn.clicked.connect(self._on_stop)
        self.stop_btn.setVisible(False)
        inp_row.addWidget(self.stop_btn)
        root.addLayout(inp_row)

        # ── Quick action row 1: Core modes ──
        row1 = QtWidgets.QHBoxLayout()
        row1.setSpacing(4)
        for label, cmd in [
            ("🎯 Hunter", "hunter"), ("🚀 Freeroam", "freeroam"),
            ("🔨 Rebuild", "rebuild"), ("📡 Schema", "schema"),
            ("📐 Architect", "architect"),
        ]:
            b = QtWidgets.QPushButton(label)
            b.setStyleSheet(STYLE_BTN)
            b.clicked.connect(lambda checked, c=cmd: self.send_message(c))
            row1.addWidget(b)
        row1.addStretch()
        root.addLayout(row1)

        # ── Quick action row 2: Analysis tools ──
        row2 = QtWidgets.QHBoxLayout()
        row2.setSpacing(4)
        for label, cmd in [
            ("🏺 Archaeology", "archaeology"), ("🏛 Classes", "classes"),
            ("⚠ What-If", "whatif "), ("🐞 Debug", "userdebug"),
            ("🔄 Resume", "resume"), ("🗑 Reset", "reset"),
        ]:
            b = QtWidgets.QPushButton(label)
            b.setStyleSheet(STYLE_BTN)
            if cmd.endswith(" "):
                b.clicked.connect(lambda checked, c=cmd: self._prefill_input(c))
            else:
                b.clicked.connect(lambda checked, c=cmd: self.send_message(c))
            row2.addWidget(b)
        row2.addStretch()
        root.addLayout(row2)

        # ── Quick action row 3: New advanced features ──
        row3 = QtWidgets.QHBoxLayout()
        row3.setSpacing(4)
        for label, cmd in [
            ("🧹 Sanitize", "sanitize"), ("🧮 SIMD Lift", "simd"),
            ("☕ JNI Map", "jni"), ("💀 Exploit", "exploit "),
            ("🛡 Bypass", "bypass"), ("📊 Progress", "progress"),
            ("🔰 YARA", "yara"), ("📝 Strings", "strings_cluster"),
        ]:
            b = QtWidgets.QPushButton(label)
            b.setStyleSheet(STYLE_BTN)
            if cmd.endswith(" "):
                b.clicked.connect(lambda checked, c=cmd: self._prefill_input(c))
            else:
                b.clicked.connect(lambda checked, c=cmd: self.send_message(c))
            row3.addWidget(b)
        row3.addStretch()
        root.addLayout(row3)

        self.parent.setLayout(root)

        # Welcome message
        self._append(
            "<b style='color:#e94560;'>━━━ REAPER — IDA-AI Suite ━━━</b><br>"
            f"<span style='color:#808080;'>Mode: {'⚡ Autonomous' if self.agent.autonomous else '🛡 Interactive'} | "
            f"Provider: {self.groq.active_provider} | Type <b>help</b> for commands</span>"
        )

    def OnClose(self, form):
        pass

    def _on_graph_action(self, action_str):
        """Handle knowledge graph node clicks/right-clicks."""
        if action_str.startswith("JUMP:"):
            ea_str = action_str[5:]
            try:
                import idc
                ea = int(ea_str, 0)
                idc.jumpto(ea)
            except Exception:
                pass
        elif action_str.startswith("ANALYZE:"):
            parts = action_str[8:].split(":", 1)
            ea_str = parts[0]
            name = parts[1] if len(parts) > 1 else ea_str
            self.send_message(f"Please analyze {name} at {ea_str}")

    # ── Public API ──

    def send_message(self, message=None):
        if message is None or not isinstance(message, str):
            message = self.input_field.text().strip()
        if not message:
            return
        self.input_field.clear()
        self._append(f"<br><b style='color:#4EC9B0;'>[You]</b> {self._esc(message)}")
        self._cancel_event.clear()
        self._set_busy(True)

        def worker():
            try:
                if self._cancel_event.is_set():
                    self.signals.done.emit()
                    return

                if message.strip().lower() == "help":
                    self.signals.status.emit(HELP_HTML)
                    self.signals.done.emit()
                    return

                from .commands import dispatch_command, COMMAND_MAP
                parts = message.split()
                cmd = parts[0].lower()

                # Check if it's ask + query
                if cmd == "ask":
                    query = message[4:].strip()
                    if query:
                        self.agent.chat(query)
                    else:
                        self.signals.error.emit("Usage: ask &lt;question&gt;")
                    self.signals.done.emit()
                    return

                if cmd in COMMAND_MAP:
                    dispatch_command(message, self)
                    if cmd not in ("freeroam", "rebuild", "schema", "hunter",
                                   "architect", "archaeology", "classes", "whatif",
                                   "diff", "port", "userdebug"):
                        pass  # done already emitted
                    else:
                        self.signals.done.emit()
                    return

                # Freeform chat
                self.agent.chat(message)
                self.signals.done.emit()

            except Exception as e:
                if not self._cancel_event.is_set():
                    self.signals.error.emit(f"Exception: {e}<br>{traceback.format_exc()}")
                self.signals.done.emit()

        self.agent_thread = threading.Thread(target=worker, daemon=True)
        self.agent_thread.start()

    def _on_stop(self):
        """Stop the currently running agent/swarm operation."""
        self._cancel_event.set()
        # Force the agent to exit on next loop iteration
        self.agent.max_turns = 0
        self._append("<div style='color:#F44747;'><b>⛔ Stopping...</b></div>")
        # Give the thread a moment, then force UI back to idle
        def _force_done():
            import time
            time.sleep(2)
            # Restore max_turns for next run
            self.agent.max_turns = self.config.get("max_auto_turns", 300)
            self.signals.done.emit()
        threading.Thread(target=_force_done, daemon=True).start()

    # ── Helpers ──

    def _prefill_input(self, prefix):
        self.input_field.setText(prefix)
        self.input_field.setFocus()

    def _set_busy(self, busy):
        self.input_field.setEnabled(not busy)
        self.send_btn.setEnabled(not busy)
        self.stop_btn.setVisible(busy)

    def _append(self, html):
        self.chat.append(html)
        sb = self.chat.verticalScrollBar()
        sb.setValue(sb.maximum())

    @staticmethod
    def _esc(text):
        return str(text).replace("<", "&lt;").replace(">", "&gt;").replace("\\n", "<br>")

    # ── Signal Slots ──

    def _on_thinking(self, thoughts):
        self._append(f"<div style='color:#C586C0; font-style:italic;'><b>[Thinking]</b><br>{self._esc(thoughts)}</div>")

    def _on_commands(self, commands):
        html = "<b style='color:#DCDCAA;'>[Executing]</b><br>"
        for c in commands:
            tool = c.get("tool", "")
            params = json.dumps(c.get("params", {}))
            if len(params) > 150:
                params = params[:147] + "..."
            html += f"&nbsp;&nbsp;• <b>{tool}</b> <i style='color:#808080;'>{self._esc(params)}</i><br>"
        self._append(html)

    def _on_results(self, results):
        for r in results:
            tool = r.get("tool", "")
            res = str(r.get("result", ""))
            if res.startswith("ERROR:"):
                self._append(f"<div style='color:#F44747;'>&nbsp;&nbsp;✗ {tool}: {self._esc(res[:300])}</div>")
            elif res.startswith("OK:"):
                self._append(f"<div style='color:#6A9955;'>&nbsp;&nbsp;✓ {tool}: {self._esc(res[:300])}</div>")
            else:
                self._append(f"<div style='color:#9CDCFE;'>&nbsp;&nbsp;✓ {tool}: done ({len(res)} chars)</div>")

    def _on_summary(self, summary):
        self._append(f"<div style='color:#4FC1FF;'><hr><b>[Summary]</b><br>{self._esc(summary)}<hr></div>")

    def _on_final_answer(self, raw):
        try:
            obj = json.loads(raw)
            text = obj.get("summary", raw) if isinstance(obj, dict) else raw
        except Exception:
            text = raw
        self._append(f"<br><b style='color:#CE9178;'>[IDA-AI]</b><br>{self._esc(text)}<br>")

    def _on_status(self, msg):
        self._append(f"<div style='color:#808080;'><i>{msg}</i></div>")

    def _on_error(self, msg):
        self._append(f"<div style='color:#F44747;'><b>[Error]</b> {msg}</div>")

    def _on_done(self):
        self._set_busy(False)
        self.input_field.setFocus()
        self.swarm_label.setVisible(False)

    def _on_swarm_update(self, status_dict):
        if not status_dict:
            return
        lines = []
        for wid, info in sorted(status_dict.items()):
            if info.get("target", "Idle") != "Idle":
                lines.append(f"W{wid}: {info['target']} T{info.get('turn', 0)} — {info.get('status', '')}")
        if lines:
            self.swarm_label.setText(" | ".join(lines[:5]))
            self.swarm_label.setVisible(True)

    def _on_swarm_progress(self, done, total):
        pct = (done / total * 100) if total > 0 else 0
        self.swarm_label.setText(f"Progress: {done}/{total} ({pct:.1f}%)")
        self.swarm_label.setVisible(True)
