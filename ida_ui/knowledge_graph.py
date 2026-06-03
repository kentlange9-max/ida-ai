"""
Interactive Knowledge Graph — Vis.js function graph embedded in QWebEngineView.
Clicking a node jumps IDA to that function. Right-click triggers analysis.
"""
import json
import threading

try:
    from PyQt5 import QtWidgets, QtCore
    from PyQt5.QtWebEngineWidgets import QWebEngineView, QWebEnginePage
except ImportError:
    try:
        from PySide6 import QtWidgets, QtCore
        from PySide6.QtWebEngineWidgets import QWebEngineView
        from PySide6.QtWebEngineCore import QWebEnginePage
    except ImportError:
        QWebEngineView = None


VIS_HTML_TEMPLATE = """<!DOCTYPE html>
<html><head>
<meta charset="utf-8">
<script src="https://unpkg.com/vis-network@9.1.6/standalone/umd/vis-network.min.js"></script>
<style>
body { margin: 0; background: #1a1a2e; font-family: Consolas, monospace; }
#graph { width: 100%%; height: 100vh; }
#controls { position: absolute; top: 8px; left: 8px; z-index: 10; }
#controls button {
    background: #e94560; color: white; border: none; padding: 4px 10px;
    border-radius: 3px; cursor: pointer; margin-right: 4px; font-size: 9pt;
}
#controls button:hover { background: #ff6b6b; }
#info { position: absolute; bottom: 8px; left: 8px; color: #808080; font-size: 9pt; z-index: 10; }
</style>
</head><body>
<div id="controls">
    <button onclick="fitAll()">Fit All</button>
    <button onclick="togglePhysics()">Toggle Physics</button>
</div>
<div id="info">Click node to jump in IDA | Right-click to analyze</div>
<div id="graph"></div>
<script>
var nodes = new vis.DataSet(%(nodes)s);
var edges = new vis.DataSet(%(edges)s);
var container = document.getElementById('graph');
var data = { nodes: nodes, edges: edges };
var options = {
    nodes: { shape: 'dot', font: { color: '#d4d4d4', size: 10 }, borderWidth: 2 },
    edges: { arrows: 'to', color: { color: '#0f3460', highlight: '#e94560' }, smooth: { type: 'continuous' } },
    physics: { solver: 'forceAtlas2Based', forceAtlas2Based: { gravitationalConstant: -30, springLength: 100 } },
    interaction: { hover: true, tooltipDelay: 200 },
    layout: { improvedLayout: true },
    groups: {
        analyzed: { color: { background: '#6A9955', border: '#4EC9B0' } },
        unanalyzed: { color: { background: '#e94560', border: '#F44747' } },
        hub: { color: { background: '#DCDCAA', border: '#CE9178' }, size: 25 }
    }
};
var network = new vis.Network(container, data, options);

network.on('click', function(params) {
    if (params.nodes.length > 0) {
        var nodeId = params.nodes[0];
        var node = nodes.get(nodeId);
        if (node && node.ea) {
            // Communicate to Qt via title change (hacky but works without WebChannel)
            document.title = 'JUMP:' + node.ea;
        }
    }
});

network.on('oncontext', function(params) {
    params.event.preventDefault();
    if (params.nodes.length > 0) {
        var nodeId = params.nodes[0];
        var node = nodes.get(nodeId);
        if (node && node.ea) {
            document.title = 'ANALYZE:' + node.ea + ':' + node.label;
        }
    }
});

function fitAll() { network.fit(); }
var physicsOn = true;
function togglePhysics() { physicsOn = !physicsOn; network.setOptions({physics: {enabled: physicsOn}}); }
</script>
</body></html>"""


class KnowledgeGraphWidget(QtWidgets.QWidget):
    """Vis.js knowledge graph embedded in Qt."""

    action_requested = QtCore.pyqtSignal(str)  # "JUMP:0x..." or "ANALYZE:0x...:name"

    def __init__(self, ida_client, parent=None):
        super().__init__(parent)
        self.ida = ida_client
        self._init_ui()

    def _init_ui(self):
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(2, 2, 2, 2)

        toolbar = QtWidgets.QHBoxLayout()
        self.refresh_btn = QtWidgets.QPushButton("🔄 Refresh Graph")
        self.refresh_btn.setStyleSheet(
            "QPushButton { background: #16213e; color: #d4d4d4; border: 1px solid #0f3460; "
            "padding: 4px 10px; border-radius: 3px; } QPushButton:hover { border-color: #e94560; }"
        )
        self.refresh_btn.clicked.connect(self.refresh)
        toolbar.addWidget(self.refresh_btn)

        self.depth_spin = QtWidgets.QSpinBox()
        self.depth_spin.setRange(1, 5)
        self.depth_spin.setValue(2)
        self.depth_spin.setPrefix("Depth: ")
        self.depth_spin.setStyleSheet("QSpinBox { background: #16213e; color: #d4d4d4; border: 1px solid #0f3460; padding: 2px; }")
        toolbar.addWidget(self.depth_spin)

        self.filter_input = QtWidgets.QLineEdit()
        self.filter_input.setPlaceholderText("Filter by name (optional)...")
        self.filter_input.setStyleSheet(
            "QLineEdit { background: #16213e; color: #e0e0e0; border: 1px solid #0f3460; "
            "border-radius: 3px; padding: 4px; font-size: 9pt; }"
        )
        toolbar.addWidget(self.filter_input)
        toolbar.addStretch()
        layout.addLayout(toolbar)

        if QWebEngineView is not None:
            self.web = QWebEngineView()
            self.web.setStyleSheet("background: #1a1a2e;")
            self.web.titleChanged.connect(self._on_title_change)
            layout.addWidget(self.web)
        else:
            lbl = QtWidgets.QLabel("QWebEngineView not available.\nInstall PyQtWebEngine: pip install PyQtWebEngine")
            lbl.setStyleSheet("color: #F44747; padding: 20px;")
            layout.addWidget(lbl)
            self.web = None

    def refresh(self):
        if not self.web:
            return
        self.refresh_btn.setEnabled(False)
        threading.Thread(target=self._build_graph, daemon=True).start()

    def _build_graph(self):
        try:
            name_filter = self.filter_input.text().strip()
            params = {}
            if name_filter:
                params["filter"] = name_filter

            funcs = self.ida.execute("list_functions", params)
            if isinstance(funcs, dict) and "result" in funcs:
                funcs = funcs["result"]

            # Limit to manageable size
            funcs = funcs[:500]

            nodes = []
            edges = []
            node_ids = set()

            for f in funcs:
                ea = f.get("ea", 0)
                name = f.get("name", f"sub_{ea:X}")
                is_sub = name.startswith("sub_")
                group = "unanalyzed" if is_sub else "analyzed"
                nodes.append({
                    "id": ea, "label": name, "ea": hex(ea),
                    "group": group, "title": f"{name} ({f.get('size', 0)} bytes)"
                })
                node_ids.add(ea)

            # Get xrefs for visible nodes (batch, limited)
            for f in funcs[:100]:
                ea = f.get("ea", 0)
                try:
                    xrefs = self.ida.execute("xrefs_from", {"ea": ea})
                    xref_data = xrefs.get("result", xrefs) if isinstance(xrefs, dict) else xrefs
                    if isinstance(xref_data, list):
                        for x in xref_data[:10]:
                            target_ea = x.get("to_ea", x.get("ea", 0))
                            if target_ea in node_ids and target_ea != ea:
                                edges.append({"from": ea, "to": target_ea})
                except Exception:
                    pass

            # Mark hubs (>5 edges)
            edge_count = {}
            for e in edges:
                edge_count[e["to"]] = edge_count.get(e["to"], 0) + 1
            for n in nodes:
                if edge_count.get(n["id"], 0) > 5:
                    n["group"] = "hub"

            html = VIS_HTML_TEMPLATE % {
                "nodes": json.dumps(nodes),
                "edges": json.dumps(edges)
            }

            QtCore.QMetaObject.invokeMethod(self, "_load_html",
                                            QtCore.Qt.QueuedConnection,
                                            QtCore.Q_ARG(str, html))
        except Exception as e:
            QtCore.QMetaObject.invokeMethod(self, "_load_html",
                                            QtCore.Qt.QueuedConnection,
                                            QtCore.Q_ARG(str, f"<html><body style='color:red;'>Error: {e}</body></html>"))

    @QtCore.pyqtSlot(str)
    def _load_html(self, html):
        if self.web:
            self.web.setHtml(html)
        self.refresh_btn.setEnabled(True)

    def _on_title_change(self, title):
        if title.startswith("JUMP:") or title.startswith("ANALYZE:"):
            self.action_requested.emit(title)
