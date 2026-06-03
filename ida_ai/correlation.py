"""Cross-binary function correlation helpers."""

import os
import time

from .utils import ensure_dir, load_json, save_json


class FunctionCorrelationStore:
    def __init__(self, workspace_path):
        self.workspace_path = workspace_path
        ensure_dir(os.path.join(workspace_path, "correlation"))
        self.path = os.path.join(workspace_path, "correlation", "functions.json")
        self._items = load_json(self.path, [])
        if not isinstance(self._items, list):
            self._items = []

    def import_export(self, path, binary_id=None):
        data = load_json(path, {})
        binary_id = binary_id or data.get("binary") or data.get("name") or os.path.basename(path)
        rows = data if isinstance(data, list) else data.get("functions", data.get("hashes", []))
        imported = 0
        for row in rows or []:
            item = self._normalize(row, binary_id)
            if not item:
                continue
            self._items = [i for i in self._items if not (i.get("binary") == item["binary"] and i.get("ea") == item["ea"])]
            self._items.append(item)
            imported += 1
        save_json(self.path, self._items)
        return {"binary": binary_id, "imported": imported, "total": len(self._items), "path": self.path}

    def add_many(self, binary_id, rows):
        imported = 0
        for row in rows:
            item = self._normalize(row, binary_id)
            if item:
                self._items.append(item)
                imported += 1
        save_json(self.path, self._items)
        return imported

    def _normalize(self, row, binary_id):
        if not isinstance(row, dict):
            return None
        ea = row.get("ea", row.get("address", row.get("start_ea")))
        name = row.get("name", row.get("function", str(ea)))
        h = row.get("hash", row.get("sha256", row.get("byte_hash", "")))
        return {
            "binary": binary_id,
            "ea": str(ea),
            "name": name,
            "hash": h,
            "size": int(row.get("size", 0) or 0),
            "strings": sorted(row.get("strings", [])) if isinstance(row.get("strings", []), (list, set, tuple)) else [],
            "callees": sorted(row.get("callees", row.get("callee_names", []))) if isinstance(row.get("callees", row.get("callee_names", [])), (list, set, tuple)) else [],
            "metadata": row,
            "imported_at": time.time(),
        }

    def match(self, query, threshold=0.45, limit=20, exclude_binary=None):
        target = self._resolve(query)
        if not target:
            return {"error": "target not found", "query": query}
        matches = []
        for item in self._items:
            if item is target:
                continue
            if exclude_binary and item.get("binary") == exclude_binary:
                continue
            score = self.score(target, item)
            if score >= threshold:
                matches.append({
                    "score": round(score, 4),
                    "binary": item.get("binary"),
                    "ea": item.get("ea"),
                    "name": item.get("name"),
                    "size": item.get("size"),
                    "hash": item.get("hash"),
                })
        matches.sort(key=lambda item: item["score"], reverse=True)
        return {"target": self._public(target), "matches": matches[:limit], "total": len(matches)}

    def _resolve(self, query):
        q = str(query).lower()
        for item in self._items:
            if q in (str(item.get("ea")).lower(), str(item.get("name")).lower(), str(item.get("hash")).lower()):
                return item
        return None

    def score(self, a, b):
        hash_score = 1.0 if a.get("hash") and a.get("hash") == b.get("hash") else 0.0
        size_score = 1.0 - min(abs(a.get("size", 0) - b.get("size", 0)) / max(a.get("size", 0), b.get("size", 0), 1), 1.0)
        string_score = self._jaccard(a.get("strings", []), b.get("strings", []))
        callee_score = self._jaccard(a.get("callees", []), b.get("callees", []))
        name_score = 1.0 if a.get("name") == b.get("name") and a.get("name") else 0.0
        return hash_score * 0.45 + size_score * 0.20 + string_score * 0.20 + callee_score * 0.10 + name_score * 0.05

    def _jaccard(self, left, right):
        left = set(left or [])
        right = set(right or [])
        union = left | right
        if not union:
            return 0.0
        return len(left & right) / len(union)

    def clusters(self, threshold=0.75):
        clusters = []
        used = set()
        for idx, item in enumerate(self._items):
            key = self._key(item)
            if key in used:
                continue
            group = [self._public(item)]
            used.add(key)
            for other in self._items[idx + 1:]:
                other_key = self._key(other)
                if other_key in used:
                    continue
                if self.score(item, other) >= threshold:
                    group.append(self._public(other))
                    used.add(other_key)
            if len(group) > 1:
                clusters.append({"members": group, "size": len(group)})
        clusters.sort(key=lambda item: item["size"], reverse=True)
        return clusters

    def mermaid(self, threshold=0.75, limit=50):
        lines = ["graph TD"]
        edges = 0
        for cluster_idx, cluster in enumerate(self.clusters(threshold=threshold)[:limit], 1):
            prev = None
            for member in cluster["members"]:
                node = f'c{cluster_idx}_{abs(hash(member["binary"] + member["ea"]))}'
                label = f'{member["binary"]}:{member["name"]}'
                lines.append(f'  {node}["{label}"]')
                if prev:
                    lines.append(f"  {prev} --- {node}")
                    edges += 1
                prev = node
        if edges == 0:
            lines.append('  none["No clusters above threshold"]')
        return "\n".join(lines)

    def _key(self, item):
        return item.get("binary", "") + ":" + item.get("ea", "")

    def _public(self, item):
        return {
            "binary": item.get("binary"),
            "ea": item.get("ea"),
            "name": item.get("name"),
            "size": item.get("size"),
            "hash": item.get("hash"),
        }

    def stats(self):
        binaries = sorted(set(i.get("binary") for i in self._items))
        return {"functions": len(self._items), "binaries": binaries, "path": self.path}
