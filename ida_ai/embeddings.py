"""Context-aware embedding and hybrid search helpers."""

import math
import os
import re
import time

from .utils import ensure_dir, hash_data, load_json, save_json


class EmbeddingCache:
    def __init__(self, workspace_path, max_items=10000):
        self.workspace_path = workspace_path
        self.max_items = int(max_items or 10000)
        ensure_dir(os.path.join(workspace_path, "metrics"))
        self.path = os.path.join(workspace_path, "metrics", "embedding_cache.json")
        self._data = load_json(self.path, {})
        if not isinstance(self._data, dict):
            self._data = {}

    def get(self, text, model_name="default"):
        key = self.key(text, model_name)
        entry = self._data.get(key)
        if entry:
            entry["last_access"] = time.time()
            return entry.get("embedding")
        return None

    def set(self, text, embedding, model_name="default"):
        key = self.key(text, model_name)
        self._data[key] = {
            "embedding": embedding,
            "model": model_name,
            "created_at": time.time(),
            "last_access": time.time(),
        }
        self._prune()
        save_json(self.path, self._data)
        return key

    def key(self, text, model_name="default"):
        return f"{model_name}:{hash_data(text)}"

    def _prune(self):
        if len(self._data) <= self.max_items:
            return
        ordered = sorted(self._data.items(), key=lambda item: item[1].get("last_access", 0))
        for key, _entry in ordered[:len(self._data) - self.max_items]:
            self._data.pop(key, None)

    def stats(self):
        return {"entries": len(self._data), "path": self.path, "max_items": self.max_items}


class HybridKnowledgeIndex:
    """Small hybrid search facade over optional ChromaDB plus local fallback."""

    def __init__(self, workspace_path, collection_name="knowledge", model_name=None, cache=None):
        self.workspace_path = workspace_path
        self.collection_name = collection_name
        self.model_name = model_name or "sentence-transformers/all-MiniLM-L6-v2"
        self.cache = cache or EmbeddingCache(workspace_path)
        self.items_path = os.path.join(workspace_path, "hybrid_index.json")
        self.items = load_json(self.items_path, [])
        if not isinstance(self.items, list):
            self.items = []
        self._model = None
        self._collection = None
        self._init_chroma()

    def _init_chroma(self):
        try:
            import chromadb
            db_dir = os.path.join(self.workspace_path, "chroma_knowledge")
            client = chromadb.PersistentClient(path=db_dir)
            self._collection = client.get_or_create_collection(name=self.collection_name)
        except Exception:
            self._collection = None

    def _load_model(self):
        if self._model is not None:
            return self._model
        try:
            from sentence_transformers import SentenceTransformer
            self._model = SentenceTransformer(self.model_name)
        except Exception:
            self._model = False
        return self._model

    def embed(self, text):
        cached = self.cache.get(text, self.model_name)
        if cached is not None:
            return cached
        model = self._load_model()
        if not model:
            return None
        emb = model.encode([text], show_progress_bar=False)[0]
        if hasattr(emb, "tolist"):
            emb = emb.tolist()
        self.cache.set(text, emb, self.model_name)
        return emb

    def add(self, item_id, text, metadata=None):
        metadata = metadata or {}
        record = {
            "id": str(item_id),
            "text": str(text),
            "metadata": metadata,
            "timestamp": time.time(),
        }
        self.items = [i for i in self.items if i.get("id") != record["id"]]
        self.items.append(record)
        save_json(self.items_path, self.items)
        if self._collection:
            try:
                embedding = self.embed(record["text"])
                kwargs = {
                    "ids": [record["id"]],
                    "documents": [record["text"]],
                    "metadatas": [metadata],
                }
                if embedding is not None:
                    kwargs["embeddings"] = [embedding]
                self._collection.upsert(**kwargs)
            except Exception:
                pass
        return record

    def search(self, query, limit=10, filters=None):
        filters = filters or {}
        semantic = self._semantic_search(query, limit * 3, filters)
        keyword = self._keyword_search(query, limit * 3, filters)
        merged = {}
        for item in keyword + semantic:
            iid = item.get("id")
            if iid not in merged:
                merged[iid] = item
            else:
                merged[iid]["score"] = max(float(merged[iid].get("score", 0)), float(item.get("score", 0)))
                merged[iid]["sources"] = sorted(set(merged[iid].get("sources", []) + item.get("sources", [])))
        return sorted(merged.values(), key=lambda item: item.get("score", 0), reverse=True)[:limit]

    def _passes_filters(self, metadata, text, filters):
        metadata = metadata or {}
        if filters.get("topic") and filters["topic"].lower() not in str(metadata.get("topic", "")).lower():
            return False
        if filters.get("contains") and filters["contains"].lower() not in str(text).lower():
            return False
        if filters.get("arch") and filters["arch"].lower() not in str(metadata.get("arch", metadata.get("architecture", ""))).lower():
            return False
        return True

    def _semantic_search(self, query, limit, filters):
        if not self._collection:
            return []
        try:
            embedding = self.embed(query)
            if embedding is not None:
                raw = self._collection.query(query_embeddings=[embedding], n_results=limit)
            else:
                raw = self._collection.query(query_texts=[query], n_results=limit)
            docs = raw.get("documents", [[]])[0]
            metas = raw.get("metadatas", [[]])[0]
            ids = raw.get("ids", [[]])[0]
            distances = raw.get("distances", [[]])[0] if raw.get("distances") else []
            results = []
            for idx, doc in enumerate(docs):
                meta = metas[idx] if idx < len(metas) else {}
                if not self._passes_filters(meta, doc, filters):
                    continue
                distance = distances[idx] if idx < len(distances) else 0.0
                results.append({
                    "id": ids[idx] if idx < len(ids) else str(idx),
                    "text": doc,
                    "metadata": meta,
                    "score": 1.0 / (1.0 + float(distance or 0.0)),
                    "sources": ["semantic"],
                })
            return results
        except Exception:
            return []

    def _keyword_search(self, query, limit, filters):
        q_tokens = self._tokens(query)
        results = []
        for item in self.items:
            text = item.get("text", "")
            metadata = item.get("metadata", {})
            if not self._passes_filters(metadata, text, filters):
                continue
            score = self._keyword_score(q_tokens, text)
            if score <= 0:
                continue
            results.append({
                "id": item.get("id"),
                "text": text,
                "metadata": metadata,
                "score": score,
                "sources": ["keyword"],
            })
        return sorted(results, key=lambda item: item.get("score", 0), reverse=True)[:limit]

    def _tokens(self, text):
        return [t for t in re.split(r"[^a-zA-Z0-9_]+", str(text).lower()) if len(t) > 1]

    def _keyword_score(self, query_tokens, text):
        if not query_tokens:
            return 0.0
        text_lower = str(text).lower()
        text_tokens = set(self._tokens(text))
        exact = sum(1 for tok in query_tokens if tok in text_tokens)
        substr = sum(1 for tok in query_tokens if tok in text_lower)
        fuzzy = 0.0
        try:
            from rapidfuzz import fuzz
            fuzzy = fuzz.partial_ratio(" ".join(query_tokens), text_lower) / 100.0
        except Exception:
            fuzzy = self._simple_fuzzy(" ".join(query_tokens), text_lower)
        return (exact / len(query_tokens)) * 0.65 + (substr / len(query_tokens)) * 0.25 + fuzzy * 0.10

    def _simple_fuzzy(self, needle, haystack):
        if not needle or not haystack:
            return 0.0
        matches = sum(1 for ch in set(needle) if ch in haystack)
        return matches / max(len(set(needle)), 1)

    def stats(self):
        return {
            "items": len(self.items),
            "collection": self.collection_name,
            "chroma_enabled": self._collection is not None,
            "model": self.model_name,
            "cache": self.cache.stats(),
        }


class TrainingDataPipeline:
    def __init__(self, workspace_path):
        self.workspace_path = workspace_path
        ensure_dir(os.path.join(workspace_path, "training"))

    def collect_from_sessions(self, sessions_dir=None, output_name="embedding_training.jsonl"):
        sessions_dir = sessions_dir or os.path.join(self.workspace_path, "sessions")
        output_path = os.path.join(self.workspace_path, "training", output_name)
        count = 0
        ensure_dir(os.path.dirname(output_path))
        with open(output_path, "w", encoding="utf-8") as out:
            if not os.path.isdir(sessions_dir):
                return {"output_path": output_path, "records": 0}
            for name in sorted(os.listdir(sessions_dir)):
                if not name.endswith(".json"):
                    continue
                session = load_json(os.path.join(sessions_dir, name), {})
                for turn in session.get("turns", []):
                    text = turn.get("response") or turn.get("response_preview") or ""
                    if not text:
                        continue
                    record = {
                        "session": session.get("session_id", name),
                        "turn": turn.get("turn"),
                        "text": text,
                        "commands": turn.get("commands", []),
                    }
                    out.write(self._json_line(record))
                    count += 1
        return {"output_path": output_path, "records": count}

    def _json_line(self, record):
        import json
        return json.dumps(record, default=str) + "\n"
