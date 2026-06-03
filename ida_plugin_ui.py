"""
IDA-AI Integrated UI Plugin
Run this script inside IDA Pro (File -> Script file) to open the dockable chat interface.
"""
import sys
import os
import json
import threading
import time
import traceback

import idaapi
import ida_kernwin
import ida_hexrays

# ── PyQt Compatibility ──
try:
    from PyQt5 import QtWidgets, QtGui, QtCore
except ImportError:
    try:
        from PySide6 import QtWidgets, QtGui, QtCore
    except ImportError:
        try:
            from PySide2 import QtWidgets, QtGui, QtCore
        except ImportError:
            idaapi.msg("Failed to import PyQt5/PySide. Please install PyQt5 or PySide6.\n")
            raise

# ── Add module to path if needed ──
plugin_dir = os.path.dirname(os.path.abspath(__file__))
if plugin_dir not in sys.path:
    sys.path.append(plugin_dir)

# ── Import IDA-AI Core ──
try:
    from ida_ai.config import load_config
    from ida_ai.groq_client import GroqClient
    from ida_ai.ida_client import IDAClient
    from ida_ai.agent import Agent
    import ida_server
except ImportError as e:
    idaapi.msg(f"Failed to import IDA-AI components: {e}\n")
    idaapi.msg(f"Ensure you are running this from the ida-ai project directory.\n")
    raise


class WorkerSignals(QtCore.QObject):
    """Signals to safely update UI from background threads."""
    thinking = QtCore.pyqtSignal(str)
    commands = QtCore.pyqtSignal(list)
    results = QtCore.pyqtSignal(list)
    summary = QtCore.pyqtSignal(str)
    final_answer = QtCore.pyqtSignal(str)
    status = QtCore.pyqtSignal(str)
    error = QtCore.pyqtSignal(str)
    done = QtCore.pyqtSignal()


class IdaAiPluginForm(ida_kernwin.PluginForm):
    def __init__(self):
        super(IdaAiPluginForm, self).__init__()
        self.config = load_config()
        
        # Ensure IDA Server is running (in case they didn't run ida_server.py first)
        ida_server.start_server(self.config.get("ida_server_host", "127.0.0.1"), 
                                self.config.get("ida_server_port", 13370))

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
        self.signals = WorkerSignals()
        
        # Wire signals to slots
        self.signals.thinking.connect(self.on_thinking)
        self.signals.commands.connect(self.on_commands)
        self.signals.results.connect(self.on_results)
        self.signals.summary.connect(self.on_summary)
        self.signals.final_answer.connect(self.on_final_answer)
        self.signals.status.connect(self.on_status)
        self.signals.error.connect(self.on_error)
        self.signals.done.connect(self.on_agent_done)
        
        # Wire Agent callbacks to emit signals
        self.agent.on("thinking", self.signals.thinking.emit)
        self.agent.on("commands", self.signals.commands.emit)
        self.agent.on("results", self.signals.results.emit)
        self.agent.on("summary", self.signals.summary.emit)
        self.agent.on("final_answer", self.signals.final_answer.emit)
        self.agent.on("status", self.signals.status.emit)
        self.agent.on("error", self.signals.error.emit)
        self.groq.set_event_handler(lambda lvl, msg: self.signals.error.emit(msg) if lvl == "error" else self.signals.status.emit(msg))

    def OnCreate(self, form):
        """Called when the widget is created."""
        self.parent = self.FormToPyQtWidget(form)
        self.layout = QtWidgets.QVBoxLayout()

        # Chat history display
        self.chat_history = QtWidgets.QTextBrowser()
        self.chat_history.setOpenExternalLinks(True)
        # Use dark mode stylesheet by default to match IDA
        self.chat_history.setStyleSheet("""
            QTextBrowser {
                background-color: #1e1e1e;
                color: #d4d4d4;
                font-family: Consolas, monospace;
                font-size: 10pt;
                padding: 10px;
                border: 1px solid #3c3c3c;
            }
        """)
        self.layout.addWidget(self.chat_history)

        # Input layout
        self.input_layout = QtWidgets.QHBoxLayout()
        self.input_field = QtWidgets.QLineEdit()
        self.input_field.setPlaceholderText("Ask IDA-AI... (e.g., 'analyze this function')")
        self.input_field.returnPressed.connect(self.send_message)
        self.input_field.setStyleSheet("""
            QLineEdit {
                background-color: #252526;
                color: #d4d4d4;
                border: 1px solid #3c3c3c;
                padding: 5px;
                font-family: Consolas, monospace;
            }
        """)
        self.input_layout.addWidget(self.input_field)

        self.send_button = QtWidgets.QPushButton("Send")
        self.send_button.clicked.connect(self.send_message)
        self.send_button.setStyleSheet("""
            QPushButton {
                background-color: #0e639c;
                color: white;
                border: none;
                padding: 5px 15px;
            }
            QPushButton:hover {
                background-color: #1177bb;
            }
            QPushButton:disabled {
                background-color: #4d4d4d;
                color: #888888;
            }
        """)
        self.input_layout.addWidget(self.send_button)

        # Quick Action Buttons
        self.action_layout = QtWidgets.QHBoxLayout()
        
        btn_hunter = QtWidgets.QPushButton("🎯 Hunter")
        btn_hunter.clicked.connect(lambda: self.send_message("hunter"))
        
        btn_architect = QtWidgets.QPushButton("🏛️ Architect")
        btn_architect.clicked.connect(lambda: self.send_message("architect"))
        
        btn_history = QtWidgets.QPushButton("🕒 History")
        btn_history.clicked.connect(lambda: self.send_message("history"))
        
        btn_reset = QtWidgets.QPushButton("🗑️ Reset")
        btn_reset.clicked.connect(lambda: self.send_message("reset"))
        
        button_style = """
            QPushButton {
                background-color: #333333;
                color: #d4d4d4;
                border: 1px solid #444444;
                padding: 4px 8px;
                border-radius: 3px;
            }
            QPushButton:hover { background-color: #444444; }
            QPushButton:disabled { color: #666666; }
        """
        for btn in [btn_hunter, btn_architect, btn_history, btn_reset]:
            btn.setStyleSheet(button_style)
            self.action_layout.addWidget(btn)
            
        self.action_layout.addStretch()

        self.layout.addLayout(self.input_layout)
        self.layout.addLayout(self.action_layout)
        self.parent.setLayout(self.layout)

        self.append_html("<b style='color:#569CD6;'>[System]</b> IDA-AI initialized and ready. Mode: " + 
                         ("Autonomous" if self.agent.autonomous else "Interactive"))

    def OnClose(self, form):
        """Called when the widget is closed."""
        pass
        
    def append_html(self, html):
        self.chat_history.append(html)
        # Auto-scroll to bottom
        scrollbar = self.chat_history.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

    def send_message(self, message=None):
        # We can pass message directly via context menu, otherwise take from input
        if message is None or not isinstance(message, str):
            message = self.input_field.text().strip()
        if not message:
            return

        self.input_field.clear()
        self.append_html(f"<br><b style='color:#4EC9B0;'>[User]</b> {message}")

        # Disable input while processing
        self.input_field.setEnabled(False)
        self.send_button.setEnabled(False)

        def worker():
            try:
                parts = message.split()
                cmd = parts[0].lower() if parts else ""

                if cmd == "hunter":
                    self.signals.status.emit("<b>[HUNTER MODE]</b> Vulnerability Scouting started...")
                    self.agent.autonomous = True
                    self.agent.max_turns = 30
                    
                    while True:
                        self.signals.status.emit("Scouting binary for unanalyzed functions...")
                        funcs = self.ida.execute("list_functions", {})
                        if isinstance(funcs, dict) and "result" in funcs:
                            funcs = funcs["result"]
                        
                        total = len(funcs)
                        unanalyzed = [f for f in funcs if str(f.get("name", "")).startswith("sub_")]
                        analyzed = total - len(unanalyzed)
                        
                        if not unanalyzed:
                            self.signals.status.emit("<b>🎉 All functions scouted!</b>")
                            break
                            
                        target = unanalyzed[0]
                        pct = (analyzed / total) * 100 if total > 0 else 0
                        
                        self.signals.status.emit(f"<hr><b>🎯 HUNTER TARGET</b><br>Progress: {analyzed}/{total} ({pct:.1f}%)<br>Target: {target['name']} @ {target.get('ea', 0):#x}<hr>")
                        
                        prompt = (
                            f"HUNTER MODE TARGET: Please analyze the function `{target['name']}` at address `{target.get('ea', 0):#x}`. "
                            "Your sole focus is Taint Analysis and Exploit Primitive Discovery. Ignore routine renaming. "
                            "Follow user-controlled data into inner loops. Look for memcpy/strcpy buffer overflows, integer wraps, "
                            "use-after-free, or logic bypasses. If a vulnerability is found, use 'color_function' with '0x0000FF' "
                            "(Red in IDA BGR) to flag the Danger Zone. Use 'add_comment' to explain the vulnerability. "
                            "Set done=true when you have fully analyzed this specific function for vulnerabilities."
                        )
                        self.agent.reset()
                        self.agent.chat(prompt)

                elif cmd in ["freeroam", "rebuild", "schema"]:
                    self.signals.error.emit(f"Command '{cmd}' is a Swarm mode. Swarm modes currently run best in the external terminal CLI due to complex multi-threading requirements. Use 'hunter' or 'ask' here.")
                
                elif cmd == "architect":
                    self.signals.status.emit("<b>[ARCHITECT MODE]</b> Generating Technical Specification...")
                    self.agent.autonomous = True
                    self.agent.max_turns = 200
                    prompt = (
                        "ARCHITECT MODE: Your goal is to generate a comprehensive Technical Specification for this binary. "
                        "You have up to 200 turns to explore. "
                        "1. Map module boundaries and global state.\n"
                        "2. Identify the core event loop / thread model.\n"
                        "3. Find data persistence and networking routines.\n"
                        "4. Identify any cryptographic operations.\n"
                        "Use 'search_knowledge' and 'list_functions' heavily. Once you have a full picture, use 'write_document' "
                        "to output a file named 'Architecture_Spec.md', then set done=true."
                    )
                    self.agent.reset()
                    self.agent.chat(prompt)

                elif cmd == "reset":
                    self.agent.reset()
                    self.signals.status.emit("Session reset.")

                elif cmd == "history":
                    self.signals.status.emit(f"Conversation turns: {self.agent.turn} | Messages: {len(self.agent.history)}")

                elif cmd == "ask":
                    # Strip 'ask ' prefix
                    query = message[4:].strip()
                    if query:
                        self.agent.chat(query)
                    else:
                        self.signals.error.emit("Usage: ask <question>")

                else:
                    # Treat as normal freeform chat
                    self.agent.chat(message)
                    
            except Exception as e:
                self.signals.error.emit(f"Exception in agent loop: {e}<br>{traceback.format_exc()}")
            finally:
                self.signals.done.emit()

        self.agent_thread = threading.Thread(target=worker, daemon=True)
        self.agent_thread.start()

    # ── Signal Handlers (Main Thread) ──
    def on_thinking(self, thoughts):
        safe_thoughts = thoughts.replace("<", "&lt;").replace(">", "&gt;").replace("\\n", "<br>")
        self.append_html(f"<div style='color:#C586C0; font-style:italic;'><b>[Thinking]</b><br>{safe_thoughts}</div>")

    def on_commands(self, commands):
        cmd_text = "<b>[Executing Commands]</b><br>"
        for c in commands:
            tool = c.get("tool", "")
            params = json.dumps(c.get("params", {}))
            cmd_text += f"&nbsp;&nbsp;• <b>{tool}</b> <i>{params}</i><br>"
        self.append_html(f"<div style='color:#DCDCAA;'>{cmd_text}</div>")

    def on_results(self, results):
        for r in results:
            tool = r.get("tool", "")
            res = r.get("result", "")
            if isinstance(res, str) and res.startswith("ERROR:"):
                self.append_html(f"<div style='color:#F44747;'>&nbsp;&nbsp;✗ {tool}: {res}</div>")
            elif isinstance(res, str) and res.startswith("OK:"):
                self.append_html(f"<div style='color:#6A9955;'>&nbsp;&nbsp;✓ {tool}: {res}</div>")
            else:
                self.append_html(f"<div style='color:#9CDCFE;'>&nbsp;&nbsp;✓ {tool}: executed successfully.</div>")

    def on_summary(self, summary):
        safe_summary = summary.replace("<", "&lt;").replace(">", "&gt;").replace("\\n", "<br>")
        self.append_html(f"<div style='color:#4FC1FF;'><hr><b>[Intermediate Summary]</b><br>{safe_summary}<hr></div>")

    def on_final_answer(self, raw):
        try:
            obj = json.loads(raw)
            if "summary" in obj:
                safe_answer = obj["summary"].replace("<", "&lt;").replace(">", "&gt;").replace("\\n", "<br>")
            else:
                safe_answer = raw.replace("<", "&lt;").replace(">", "&gt;").replace("\\n", "<br>")
        except Exception:
            safe_answer = raw.replace("<", "&lt;").replace(">", "&gt;").replace("\\n", "<br>")
            
        self.append_html(f"<br><b style='color:#CE9178;'>[IDA-AI]</b><br>{safe_answer}<br>")

    def on_status(self, msg):
        self.append_html(f"<div style='color:#808080;'><i>{msg}</i></div>")

    def on_error(self, msg):
        self.append_html(f"<div style='color:#F44747;'><b>[Error]</b> {msg}</div>")

    def on_agent_done(self):
        self.input_field.setEnabled(True)
        self.send_button.setEnabled(True)
        self.input_field.setFocus()


# ── Context Menu Hook ──
class IdaAiContextMenuHooks(ida_kernwin.UI_Hooks):
    def __init__(self, form_instance):
        super(IdaAiContextMenuHooks, self).__init__()
        self.form_instance = form_instance

    def finish_populating_widget_popup(self, widget, popup):
        widget_type = ida_kernwin.get_widget_type(widget)
        # Add to pseudocode and disassembly views
        if widget_type in (ida_kernwin.BWN_PSEUDOCODE, ida_kernwin.BWN_DISASM):
            # General Analysis
            ida_kernwin.attach_dynamic_action_to_popup(
                widget, popup,
                ida_kernwin.action_desc_t(None, "Analyze this function", self.MenuHandler(self.form_instance, "analyze"), None, None, -1),
                "IDA-AI/"
            )
            # Explain
            ida_kernwin.attach_dynamic_action_to_popup(
                widget, popup,
                ida_kernwin.action_desc_t(None, "Explain logic in detail", self.MenuHandler(self.form_instance, "explain"), None, None, -1),
                "IDA-AI/"
            )
            # Xrefs
            ida_kernwin.attach_dynamic_action_to_popup(
                widget, popup,
                ida_kernwin.action_desc_t(None, "Analyze callers (xrefs to)", self.MenuHandler(self.form_instance, "xrefs"), None, None, -1),
                "IDA-AI/"
            )
            # Hunter (Taint Analysis)
            ida_kernwin.attach_dynamic_action_to_popup(
                widget, popup,
                ida_kernwin.action_desc_t(None, "Hunt for vulnerabilities here", self.MenuHandler(self.form_instance, "hunter"), None, None, -1),
                "IDA-AI/"
            )

    class MenuHandler(ida_kernwin.action_handler_t):
        def __init__(self, form_instance, action_type="analyze"):
            super().__init__()
            self.form_instance = form_instance
            self.action_type = action_type

        def activate(self, ctx):
            ea = ida_kernwin.get_screen_ea()
            # If Hex-Rays is active, try to get the actual function address
            if ctx.widget_type == ida_kernwin.BWN_PSEUDOCODE:
                vu = ida_hexrays.get_widget_vdui(ctx.widget)
                if vu and vu.cfunc:
                    ea = vu.cfunc.entry_ea

            func = idaapi.get_func(ea)
            if func:
                target_ea = func.start_ea
                name = idaapi.get_func_name(target_ea)
                
                if self.action_type == "analyze":
                    prompt = f"Please analyze {name} at {target_ea:#x}"
                elif self.action_type == "explain":
                    prompt = f"Please explain the purpose and internal logic of {name} at {target_ea:#x} in extreme detail."
                elif self.action_type == "xrefs":
                    prompt = f"Please find what calls {name} at {target_ea:#x} and analyze its context."
                elif self.action_type == "hunter":
                    prompt = (
                        f"HUNTER MODE TARGET: Please analyze the function `{name}` at address `{target_ea:#x}`. "
                        "Your sole focus is Taint Analysis and Exploit Primitive Discovery. Ignore routine renaming. "
                        "Follow user-controlled data into inner loops. Look for memcpy/strcpy buffer overflows, integer wraps, "
                        "use-after-free, or logic bypasses. If a vulnerability is found, use 'color_function' with '0x0000FF' "
                        "(Red in IDA BGR) to flag the Danger Zone. Use 'add_comment' to explain the vulnerability. "
                        "Set done=true when you have fully analyzed this specific function for vulnerabilities."
                    )
                    self.form_instance.agent.reset()
                    self.form_instance.agent.autonomous = True
                    self.form_instance.agent.max_turns = 30

                # Switch to our widget and send message
                ida_kernwin.activate_widget(self.form_instance.parent, True)
                self.form_instance.send_message(prompt)
            else:
                idaapi.msg("No function found at current address.\n")
            return 1

        def update(self, ctx):
            return ida_kernwin.AST_ENABLE_ALWAYS

# ── Singleton Management ──
_PLUGIN_UI = None
_UI_HOOKS = None

def show_plugin():
    global _PLUGIN_UI, _UI_HOOKS
    if _PLUGIN_UI is None:
        _PLUGIN_UI = IdaAiPluginForm()
        _PLUGIN_UI.Show("IDA-AI Chat")
        
        # Setup context menu hooks
        _UI_HOOKS = IdaAiContextMenuHooks(_PLUGIN_UI)
        _UI_HOOKS.hook()
        idaapi.msg("[IDA-AI] Plugin UI loaded successfully.\n")
    else:
        # Focus existing
        ida_kernwin.activate_widget(_PLUGIN_UI.GetWidget(), True)

if __name__ == "__main__":
    show_plugin()
