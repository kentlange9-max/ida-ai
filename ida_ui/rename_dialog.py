"""
Human-in-the-Loop Multi-Choice Rename Dialog.
Shows 3 AI-suggested names for a variable/function and lets the user pick.
Only active when agent is in non-autonomous (interactive) mode.
"""

try:
    from PyQt5 import QtWidgets, QtCore
except ImportError:
    try:
        from PySide6 import QtWidgets, QtCore
    except ImportError:
        from PySide2 import QtWidgets, QtCore


class RenameChoiceDialog(QtWidgets.QDialog):
    """Non-modal popup showing multiple rename options."""

    def __init__(self, original_name, suggestions, parent=None):
        super().__init__(parent)
        self.setWindowTitle("IDA-AI — Choose Name")
        self.setFixedWidth(380)
        self.setStyleSheet(
            "QDialog { background: #1a1a2e; }"
            "QLabel { color: #d4d4d4; font-size: 10pt; }"
            "QPushButton { background: #16213e; color: #d4d4d4; border: 1px solid #0f3460; "
            "padding: 8px 16px; border-radius: 4px; font-size: 10pt; text-align: left; }"
            "QPushButton:hover { background: #0f3460; border-color: #e94560; }"
        )
        self.chosen = None

        layout = QtWidgets.QVBoxLayout(self)

        header = QtWidgets.QLabel(f"<b style='color:#e94560;'>Rename:</b> <code>{original_name}</code>")
        header.setTextFormat(QtCore.Qt.RichText)
        layout.addWidget(header)

        sub = QtWidgets.QLabel("<span style='color:#808080;'>Pick the best name:</span>")
        sub.setTextFormat(QtCore.Qt.RichText)
        layout.addWidget(sub)

        for i, name in enumerate(suggestions[:3]):
            btn = QtWidgets.QPushButton(f"  {i+1}. {name}")
            btn.clicked.connect(lambda checked, n=name: self._pick(n))
            layout.addWidget(btn)

        # Skip button
        skip_btn = QtWidgets.QPushButton("  ⏭ Skip (keep original)")
        skip_btn.setStyleSheet(
            "QPushButton { background: #333; color: #808080; border: 1px solid #444; "
            "padding: 6px 16px; border-radius: 4px; font-size: 9pt; }"
        )
        skip_btn.clicked.connect(lambda: self._pick(None))
        layout.addWidget(skip_btn)

    def _pick(self, name):
        self.chosen = name
        self.accept()

    @staticmethod
    def ask(original_name, suggestions, parent=None):
        """Show the dialog and return the chosen name (or None to skip)."""
        dlg = RenameChoiceDialog(original_name, suggestions, parent)
        dlg.exec_()
        return dlg.chosen


def intercept_rename(agent, tool, params, parent_widget=None):
    """
    Intercept a rename command when in interactive mode.
    Returns modified params or None to skip.
    """
    if agent.autonomous:
        return params  # In autonomous mode, just do it

    original = params.get("name", params.get("new_name", ""))
    ea = params.get("ea", "")

    # Generate 3 alternative suggestions using the agent's context
    # We'll use the original plus two variations
    suggestions = [original]

    # Simple heuristic alternatives (the LLM already gave us one)
    # In a real implementation, you'd query the LLM for alternatives
    if "_" in original:
        parts = original.split("_")
        if len(parts) >= 2:
            suggestions.append("_".join(parts[::-1]))  # reversed
            suggestions.append(parts[0] + "_" + "".join(p.capitalize() for p in parts[1:]))

    # Pad to 3 if needed
    while len(suggestions) < 3:
        suggestions.append(original + "_v" + str(len(suggestions)))

    # Deduplicate
    seen = set()
    unique = []
    for s in suggestions:
        if s not in seen:
            seen.add(s)
            unique.append(s)
    suggestions = unique[:3]

    # Show dialog on main thread
    result = [None]
    event = QtCore.QEventLoop()

    def _show_dialog():
        result[0] = RenameChoiceDialog.ask(
            params.get("ea", "?"),
            suggestions,
            parent_widget
        )
        event.quit()

    QtCore.QTimer.singleShot(0, _show_dialog)
    event.exec_()

    if result[0] is None:
        return None  # User chose to skip

    params["name"] = result[0]
    if "new_name" in params:
        params["new_name"] = result[0]
    return params
