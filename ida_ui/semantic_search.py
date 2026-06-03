"""
Semantic Search widget — queries ChromaDB for natural language code search.
"""
import json
import threading

try:
    from PyQt5 import QtWidgets, QtCore
except ImportError:
    try:
        from PySide6 import QtWidgets, QtCore
    except ImportError:
        from PySide2 import QtWidgets, QtCore


class SemanticSearchWidget(QtWidgets.QWidget):
    """Dockable widget for ChromaDB-powered semantic code search."""

    result_ready = QtCore.pyqtSignal(str)

    def __init__(self, ida_client, parent=None):
        super().__init__(parent)
        self.ida = ida_client
        self._chroma = None
        self._model = None
        self._init_ui()
        self.result_ready.connect(self._display_result)

    def _init_ui(self):
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)

        header = QtWidgets.QLabel("🔍 Semantic Search (Vector RAG)")
        header.setStyleSheet("color: #e94560; font-weight: bold; font-size: 11pt;")
        layout.addWidget(header)

        row = QtWidgets.QHBoxLayout()
        self.search_input = QtWidgets.QLineEdit()
        self.search_input.setPlaceholderText("e.g. 'AES key expansion logic' or 'where is the license check?'")
        self.search_input.setStyleSheet(
            "QLineEdit { background: #16213e; color: #e0e0e0; border: 1px solid #0f3460; "
            "border-radius: 4px; padding: 6px; font-size: 10pt; }"
        )
        self.search_input.returnPressed.connect(self._on_search)
        row.addWidget(self.search_input)

        self.search_btn = QtWidgets.QPushButton("Search")
        self.search_btn.setStyleSheet(
            "QPushButton { background: #e94560; color: white; border: none; padding: 6px 14px; "
            "border-radius: 4px; font-weight: bold; } QPushButton:hover { background: #ff6b6b; }"
        )
        self.search_btn.clicked.connect(self._on_search)
        row.addWidget(self.search_btn)
        layout.addLayout(row)

        self.results_view = QtWidgets.QTextBrowser()
        self.results_view.setStyleSheet(
            "QTextBrowser { background: #1a1a2e; color: #d4d4d4; border: 1px solid #16213e; "
            "border-radius: 4px; padding: 6px; font-family: Consolas; font-size: 9pt; }"
        )
        self.results_view.setOpenExternalLinks(False)
        layout.addWidget(self.results_view)

    def _ensure_chroma(self):
        if self._chroma is not None:
            return True
        try:
            import chromadb
            client = chromadb.PersistentClient(path="./chroma_db")
            self._chroma = client.get_or_create_collection(name="ida_functions")
            return True
        except Exception:
            # Fallback: try the spotify source collection
            try:
                import chromadb
                client = chromadb.PersistentClient(path="./chroma_db")
                self._chroma = client.get_or_create_collection(name="spotify_source")
                return True
            except Exception:
                return False

    def _on_search(self):
        query = self.search_input.text().strip()
        if not query:
            return
        self.results_view.setHtml("<i style='color:#808080;'>Searching...</i>")
        self.search_btn.setEnabled(False)
        threading.Thread(target=self._do_search, args=(query,), daemon=True).start()

    def _do_search(self, query):
        try:
            # Strategy 1: ChromaDB vector search
            if self._ensure_chroma():
                results = self._chroma.query(query_texts=[query], n_results=10)
                if results and results.get("documents") and results["documents"][0]:
                    html = f"<b style='color:#e94560;'>Results for: '{query}'</b><br><hr>"
                    docs = results["documents"][0]
                    metas = results.get("metadatas", [[]])[0]
                    distances = results.get("distances", [[]])[0]

                    for i, (doc, meta, dist) in enumerate(zip(docs, metas, distances)):
                        score = max(0, 100 - (dist * 50))  # rough relevance %
                        source = meta.get("source", "unknown") if meta else "unknown"
                        preview = doc[:300].replace("<", "&lt;").replace(">", "&gt;")
                        html += (
                            f"<br><b style='color:#4EC9B0;'>#{i+1} — {source}</b> "
                            f"<span style='color:#808080;'>({score:.0f}% match)</span><br>"
                            f"<pre style='color:#9CDCFE; font-size: 8pt;'>{preview}...</pre>"
                        )
                    self.result_ready.emit(html)
                    return

            # Strategy 2: Fall back to IDA's search_knowledge tool
            try:
                result = self.ida.execute("search_knowledge", {"query": query})
                res_data = result.get("result", result)
                if res_data:
                    html = f"<b style='color:#e94560;'>Knowledge Base results for: '{query}'</b><br><hr>"
                    if isinstance(res_data, list):
                        for item in res_data[:10]:
                            if isinstance(item, dict):
                                html += f"<br><b>{item.get('key', '?')}</b>: {str(item.get('value', ''))[:200]}<br>"
                            else:
                                html += f"<br>{str(item)[:200]}<br>"
                    else:
                        html += f"<pre>{str(res_data)[:2000]}</pre>"
                    self.result_ready.emit(html)
                    return
            except Exception:
                pass

            self.result_ready.emit("<i style='color:#F44747;'>No ChromaDB found. Run 'database' or 'freeroam' first to populate the vector store.</i>")

        except Exception as e:
            self.result_ready.emit(f"<b style='color:#F44747;'>Search error:</b> {e}")
        finally:
            # Re-enable button on main thread
            QtCore.QMetaObject.invokeMethod(self.search_btn, "setEnabled",
                                            QtCore.Qt.QueuedConnection,
                                            QtCore.Q_ARG(bool, True))

    def _display_result(self, html):
        self.results_view.setHtml(html)
        self.search_btn.setEnabled(True)
