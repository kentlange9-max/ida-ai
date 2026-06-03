"""Natural-language query helpers and history."""

import os
import time

from .utils import ensure_dir, load_json, save_json


class QueryHistory:
    def __init__(self, workspace_path, max_items=500):
        self.workspace_path = workspace_path
        self.max_items = int(max_items or 500)
        ensure_dir(workspace_path)
        self.path = os.path.join(workspace_path, "query_history.json")
        self._items = load_json(self.path, [])
        if not isinstance(self._items, list):
            self._items = []

    def add(self, query, filters=None, result_count=0):
        entry = {
            "query": query,
            "filters": filters or {},
            "result_count": result_count,
            "timestamp": time.time(),
        }
        self._items.append(entry)
        self._items = self._items[-self.max_items:]
        save_json(self.path, self._items)
        return entry

    def list(self, limit=20):
        return list(reversed(self._items[-limit:]))

    def suggest(self, prefix="", limit=10):
        prefix = (prefix or "").lower()
        seen = set()
        suggestions = []
        for item in reversed(self._items):
            query = item.get("query", "")
            if prefix and not query.lower().startswith(prefix):
                continue
            if query in seen:
                continue
            seen.add(query)
            suggestions.append(query)
            if len(suggestions) >= limit:
                break
        return suggestions


def parse_query_filters(tokens):
    """Parse simple filter tokens and return (query, filters).

    Supported tokens:
      topic:<name>
      contains:<text>
      minsize:<n>
      arch:<name>

    The IDA server currently applies topic/contains for knowledge search; the
    other filters are preserved for future ranking and history.
    """
    filters = {}
    query_parts = []
    for token in tokens:
        if ":" in token:
            key, value = token.split(":", 1)
            key = key.lower().strip()
            value = value.strip()
            if key in ("topic", "contains", "minsize", "arch", "xref"):
                filters[key] = value
                continue
        query_parts.append(token)
    return " ".join(query_parts).strip(), filters
