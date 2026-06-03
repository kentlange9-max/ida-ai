import idaapi
import idc

try:
    from PyQt5 import QtWidgets, QtGui, QtCore
except ImportError:
    try:
        from PySide6 import QtWidgets, QtGui, QtCore
    except ImportError:
        print("[REAPER] Could not load PyQt5/PySide6. Theme will not be applied.")

REAPER_STYLESHEET = """
/* REAPER Theme for IDA Pro */

QWidget {
    background-color: #0d0d12;
    color: #e0e0e5;
    font-family: "Segoe UI", "Inter", sans-serif;
    font-size: 10pt;
}

QMenuBar {
    background-color: #07070a;
    border-bottom: 1px solid #1f1f2e;
}

QMenuBar::item {
    background: transparent;
    padding: 6px 10px;
}

QMenuBar::item:selected {
    background: #ff2a5f;
    color: #ffffff;
    border-radius: 4px;
}

QMenu {
    background-color: #0a0a0f;
    border: 1px solid #1f1f2e;
}

QMenu::item:selected {
    background-color: #ff2a5f;
    color: white;
}

QToolBar {
    background-color: #0a0a0f;
    border-bottom: 1px solid #1f1f2e;
    spacing: 3px;
}

QToolButton:hover {
    background-color: #2b2b3c;
    border-radius: 4px;
}

QDockWidget::title {
    background: #0a0a0f;
    padding: 6px;
    border-bottom: 1px solid #1f1f2e;
    font-weight: bold;
    color: #ff2a5f;
}

/* Custom Graph Colors */
/* (Graph colors usually require changing IDA color settings via idc.set_color, but we can style the container) */
QScrollBar:vertical {
    border: none;
    background: #0d0d12;
    width: 12px;
    margin: 0px 0px 0px 0px;
}

QScrollBar::handle:vertical {
    background: #2b2b3c;
    min-height: 20px;
    border-radius: 6px;
}

QScrollBar::handle:vertical:hover {
    background: #ff2a5f;
}

QScrollBar:horizontal {
    border: none;
    background: #0d0d12;
    height: 12px;
    margin: 0px 0px 0px 0px;
}

QScrollBar::handle:horizontal {
    background: #2b2b3c;
    min-width: 20px;
    border-radius: 6px;
}

QScrollBar::handle:horizontal:hover {
    background: #ff2a5f;
}

QTabWidget::pane {
    border: 1px solid #1f1f2e;
    background: #0d0d12;
}

QTabBar::tab {
    background: #0a0a0f;
    color: #8a8a9e;
    border: 1px solid #1f1f2e;
    border-bottom: none;
    padding: 6px 12px;
    border-top-left-radius: 4px;
    border-top-right-radius: 4px;
}

QTabBar::tab:selected {
    background: #0d0d12;
    color: #ffffff;
    border-top: 2px solid #ff2a5f;
}

QLineEdit, QTextEdit, QPlainTextEdit {
    background-color: #07070a;
    border: 1px solid #1f1f2e;
    color: #00ff88;
    font-family: "Consolas", monospace;
    padding: 4px;
    border-radius: 4px;
}

QPushButton {
    background-color: #2b2b3c;
    border: 1px solid #1f1f2e;
    color: #ffffff;
    padding: 6px 16px;
    border-radius: 4px;
    font-weight: bold;
}

QPushButton:hover {
    background-color: #ff2a5f;
    border-color: #ff5e87;
}

QPushButton:pressed {
    background-color: #d11a47;
}

QTreeView, QListView, QTableView {
    background-color: #0d0d12;
    alternate-background-color: #0a0a0f;
    color: #e0e0e5;
    border: 1px solid #1f1f2e;
    gridline-color: #1f1f2e;
}

QHeaderView::section {
    background-color: #0a0a0f;
    color: #ff2a5f;
    padding: 4px;
    border: 1px solid #1f1f2e;
    font-weight: bold;
}
"""

def apply_reaper_theme():
    """Applies the REAPER cyberpunk dark theme to the main IDA window."""
    try:
        # Get IDA's main window
        if hasattr(idaapi, 'get_main_widget'):
            # Newer IDA APIs (7.x / 8.x / 9.x)
            main_widget = idaapi.get_main_widget()
            if main_widget:
                if isinstance(main_widget, QtWidgets.QWidget):
                    app = QtWidgets.QApplication.instance()
                    app.setStyleSheet(REAPER_STYLESHEET)
                    print("[REAPER] Theme successfully applied to QApplication.")
                    _apply_ida_graph_colors()
                    return
        
        # Fallback for getting main window
        app = QtWidgets.QApplication.instance()
        if app:
            app.setStyleSheet(REAPER_STYLESHEET)
            print("[REAPER] Theme successfully applied to QApplication (Fallback).")
            _apply_ida_graph_colors()
    except Exception as e:
        print(f"[REAPER] Error applying theme: {e}")

def _apply_ida_graph_colors():
    """Set some IDA-specific internal colors for the disassembly graph to match the dark aesthetic."""
    try:
        # BG color
        idc.set_color(idc.CIC_ITEM, idc.DEFCOLOR)
        # We don't overwrite everything automatically as users might have their own font/color 
        # preferences in IDA options, but we could hook more if desired.
        print("[REAPER] Note: For full effect, set IDA's disassembly background to #0d0d12 in Options->Colors.")
    except:
        pass

if __name__ == '__main__':
    apply_reaper_theme()
