"""Cache manager for IDA-AI — memory, disk, and optional Redis backends."""

import time
import json
import os
import fnmatch
import hashlib
import threading
from collections import OrderedDict
from pathlib import Path

from .base import CacheBackend
from .utils import ensure_dir, get_cache_key, format_address

try:
    import redis
    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False


# ═══ CACHE ENTRY ═══

class CacheEntry:
    def __init__(self, key, value, ttl=3600):
        self.key = key
        self.value = value
        self.created_at = time.time()
        self.accessed_at = time.time()
        self.ttl = ttl
        self.hit_count = 0

    def is_expired(self):
        if self.ttl is None or self.ttl <= 0:
            return False
        return (time.time() - self.created_at) > self.ttl

    def touch(self):
        self.accessed_at = time.time()
        self.hit_count += 1


# ═══ MEMORY CACHE ═══

class MemoryCache(CacheBackend):
    """LRU memory cache with TTL support."""

    def __init__(self, max_size=1000):
        self._cache = OrderedDict()   # key -> CacheEntry
        self._lock = threading.Lock()
        self._hits = 0
        self._misses = 0
        self.max_size = max_size

    def get(self, key):
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                self._misses += 1
                return None
            if entry.is_expired():
                del self._cache[key]
                self._misses += 1
                return None
            # LRU: move to end
            self._cache.move_to_end(key)
            entry.touch()
            self._hits += 1
            return entry.value

    def set(self, key, value, ttl=3600):
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                self._cache[key].value = value
                self._cache[key].ttl = ttl
                self._cache[key].created_at = time.time()
                return
            if len(self._cache) >= self.max_size:
                self._evict_lru()
            self._cache[key] = CacheEntry(key, value, ttl)
            self._cache.move_to_end(key)

    def delete(self, key):
        with self._lock:
            self._cache.pop(key, None)

    def invalidate(self, pattern):
        with self._lock:
            to_delete = [k for k in self._cache if fnmatch.fnmatch(k, pattern)]
            for k in to_delete:
                del self._cache[k]
        return len(to_delete)

    def get_stats(self):
        with self._lock:
            total = self._hits + self._misses
            return {
                "hits": self._hits,
                "misses": self._misses,
                "size": len(self._cache),
                "max_size": self.max_size,
                "hit_rate": (self._hits / total) if total > 0 else 0.0,
            }

    def _evict_lru(self):
        # Called under lock — evict oldest accessed entry
        if self._cache:
            self._cache.popitem(last=False)

    def clear(self):
        with self._lock:
            self._cache.clear()
            self._hits = 0
            self._misses = 0


# ═══ DISK CACHE ═══

class DiskCache(CacheBackend):
    """JSON-based disk cache with TTL. Stores entries as individual JSON files."""

    def __init__(self, path=None, max_size=10000):
        if path is None:
            path = os.path.join(os.path.expanduser("~"), ".ida_ai", "cache")
        self._path = Path(path)
        self.max_size = max_size
        self._hits = 0
        self._misses = 0
        self._lock = threading.Lock()
        ensure_dir(self._path)

    def _key_to_path(self, key):
        h = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self._path / (h + ".json")

    def get(self, key):
        p = self._key_to_path(key)
        try:
            with self._lock:
                if not p.exists():
                    self._misses += 1
                    return None
                with open(p, "r", encoding="utf-8") as f:
                    data = json.load(f)
                ttl = data.get("ttl", 0)
                created_at = data.get("created_at", 0)
                if ttl and ttl > 0 and (time.time() - created_at) > ttl:
                    p.unlink(missing_ok=True)
                    self._misses += 1
                    return None
                # touch accessed_at
                data["accessed_at"] = time.time()
                data["hit_count"] = data.get("hit_count", 0) + 1
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(data, f)
                self._hits += 1
                return data.get("value")
        except Exception:
            self._misses += 1
            return None

    def set(self, key, value, ttl=3600):
        p = self._key_to_path(key)
        try:
            with self._lock:
                data = {
                    "key": key,
                    "value": value,
                    "created_at": time.time(),
                    "accessed_at": time.time(),
                    "ttl": ttl,
                    "hit_count": 0,
                }
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(data, f)
        except Exception:
            pass

    def delete(self, key):
        p = self._key_to_path(key)
        try:
            with self._lock:
                p.unlink(missing_ok=True)
        except Exception:
            pass

    def invalidate(self, pattern):
        count = 0
        try:
            with self._lock:
                # We don't store the original key in the filename, so we load and match
                for cache_file in self._path.glob("*.json"):
                    try:
                        with open(cache_file, "r", encoding="utf-8") as f:
                            data = json.load(f)
                        if fnmatch.fnmatch(data.get("key", ""), pattern):
                            cache_file.unlink(missing_ok=True)
                            count += 1
                    except Exception:
                        continue
        except Exception:
            pass
        return count

    def get_stats(self):
        total = self._hits + self._misses
        try:
            size = sum(1 for _ in self._path.glob("*.json"))
        except Exception:
            size = 0
        return {
            "hits": self._hits,
            "misses": self._misses,
            "size": size,
            "max_size": self.max_size,
            "hit_rate": (self._hits / total) if total > 0 else 0.0,
            "path": str(self._path),
        }

    def clear(self):
        try:
            with self._lock:
                for f in self._path.glob("*.json"):
                    f.unlink(missing_ok=True)
                self._hits = 0
                self._misses = 0
        except Exception:
            pass


# ═══ REDIS CACHE ═══

class RedisCache(CacheBackend):
    """Redis-backed cache. Only instantiated when REDIS_AVAILABLE."""

    _PREFIX = "ida_ai:cache:"

    def __init__(self, redis_url, default_ttl=3600):
        if not REDIS_AVAILABLE:
            raise RuntimeError("redis package not installed")
        self._r = redis.from_url(redis_url)
        self.default_ttl = default_ttl
        self._hits = 0
        self._misses = 0

    def _rkey(self, key):
        return self._PREFIX + key

    def get(self, key):
        try:
            raw = self._r.get(self._rkey(key))
            if raw is None:
                self._misses += 1
                return None
            self._hits += 1
            data = json.loads(raw)
            return data.get("value")
        except Exception:
            self._misses += 1
            return None

    def set(self, key, value, ttl=None):
        if ttl is None:
            ttl = self.default_ttl
        try:
            data = json.dumps({"key": key, "value": value, "created_at": time.time()})
            if ttl and ttl > 0:
                self._r.setex(self._rkey(key), int(ttl), data)
            else:
                self._r.set(self._rkey(key), data)
        except Exception:
            pass

    def delete(self, key):
        try:
            self._r.delete(self._rkey(key))
        except Exception:
            pass

    def invalidate(self, pattern):
        count = 0
        try:
            full_pattern = self._PREFIX + pattern
            cursor = 0
            while True:
                cursor, keys = self._r.scan(cursor, match=full_pattern, count=100)
                for k in keys:
                    # Strip prefix and match original key pattern
                    k_str = k.decode() if isinstance(k, bytes) else k
                    orig_key = k_str[len(self._PREFIX):]
                    if fnmatch.fnmatch(orig_key, pattern):
                        self._r.delete(k)
                        count += 1
                if cursor == 0:
                    break
        except Exception:
            pass
        return count

    def get_stats(self):
        total = self._hits + self._misses
        try:
            size = len(self._r.keys(self._PREFIX + "*"))
        except Exception:
            size = -1
        return {
            "hits": self._hits,
            "misses": self._misses,
            "size": size,
            "hit_rate": (self._hits / total) if total > 0 else 0.0,
        }

    def clear(self):
        try:
            keys = self._r.keys(self._PREFIX + "*")
            if keys:
                self._r.delete(*keys)
            self._hits = 0
            self._misses = 0
        except Exception:
            pass


# ═══ CACHE MANAGER ═══

class CacheManager:
    """
    Unified cache manager for IDA-AI.
    Wraps memory, disk, or Redis backend and provides domain-specific helpers
    for decompilation results, xrefs, and string lookups.
    """

    def __init__(self, backend="memory", redis_url=None, disk_path=None, max_size=1000, ttl=3600):
        self.default_ttl = ttl

        if backend == "redis" and REDIS_AVAILABLE and redis_url:
            try:
                self._backend = RedisCache(redis_url, default_ttl=ttl)
            except Exception:
                self._backend = MemoryCache(max_size=max_size)
        elif backend == "disk":
            self._backend = DiskCache(path=disk_path, max_size=max_size)
        else:
            self._backend = MemoryCache(max_size=max_size)

    # ── Decompilation ──────────────────────────────────────────────────────

    def get_decomp(self, func_hash):
        key = get_cache_key("decomp", func_hash)
        return self._backend.get(key)

    def set_decomp(self, func_hash, decomp_text, ttl=None):
        key = get_cache_key("decomp", func_hash)
        self._backend.set(key, decomp_text, ttl=ttl or self.default_ttl)

    # ── Xrefs ──────────────────────────────────────────────────────────────

    def get_xrefs(self, address, direction):
        key = get_cache_key("xrefs_" + direction, address)
        return self._backend.get(key)

    def set_xrefs(self, address, direction, xrefs, ttl=None):
        key = get_cache_key("xrefs_" + direction, address)
        self._backend.set(key, xrefs, ttl=ttl or self.default_ttl)

    # ── Strings ────────────────────────────────────────────────────────────

    def get_strings(self, func_address):
        key = get_cache_key("strings", func_address)
        return self._backend.get(key)

    def set_strings(self, func_address, strings, ttl=None):
        key = get_cache_key("strings", func_address)
        self._backend.set(key, strings, ttl=ttl or self.default_ttl)

    # ── Generic ────────────────────────────────────────────────────────────

    def get(self, key):
        return self._backend.get(key)

    def set(self, key, value, ttl=None):
        self._backend.set(key, value, ttl=ttl or self.default_ttl)

    def delete(self, key):
        self._backend.delete(key)

    # ── Invalidation ───────────────────────────────────────────────────────

    def invalidate(self, pattern):
        return self._backend.invalidate(pattern)

    def invalidate_function(self, func_address):
        addr_str = format_address(func_address) if isinstance(func_address, int) else str(func_address)
        patterns = [
            "decomp:" + addr_str,
            "xrefs_to:" + addr_str,
            "xrefs_from:" + addr_str,
            "strings:" + addr_str,
            "*:" + addr_str + ":*",
            "*:" + addr_str,
        ]
        count = 0
        for p in patterns:
            try:
                count += self._backend.invalidate(p) or 0
            except Exception:
                pass
        return count

    # ── Stats / Housekeeping ───────────────────────────────────────────────

    def get_stats(self):
        stats = self._backend.get_stats()
        # Ensure canonical fields always present
        stats.setdefault("hits", 0)
        stats.setdefault("misses", 0)
        stats.setdefault("size", 0)
        total = stats["hits"] + stats["misses"]
        stats["hit_rate"] = (stats["hits"] / total) if total > 0 else 0.0
        return stats

    def clear(self):
        try:
            self._backend.clear()
        except Exception:
            pass
