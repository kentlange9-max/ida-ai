"""Collaborative multi-user analysis support.

The module provides a dependency-light local JSON backend by default and can
use MongoDB when a mongodb:// URL is supplied. PostgreSQL deployments can still
use the same public API through the local backend until a dedicated adapter is
configured.
"""

import json
import os
import threading
import time
import uuid

from .utils import ensure_dir, load_json, save_json


class CollaborativeSession:
    """Shared analysis state with user attribution, comments, and conflicts."""

    def __init__(self, workspace_path, db_url=None, user_id=None, permissions="read-write", auth_required=False, auth_token=None, auth_tokens=None):
        self.workspace_path = workspace_path
        self.db_url = db_url
        self.user_id = user_id or os.environ.get("IDA_AI_USER") or "agent"
        self.permissions = permissions
        self.auth_required = bool(auth_required)
        self.auth_token = auth_token or os.environ.get("IDA_AI_COLLAB_TOKEN")
        self.auth_tokens = auth_tokens or {}
        self._lock = threading.RLock()
        self._listeners = []
        self._mongo = None
        self._state_path = os.path.join(workspace_path, "collaboration.json")
        ensure_dir(workspace_path)
        self._state = self._load_state()
        self._connect()
        self.register_user(self.user_id, permissions=permissions, token=self.auth_token)

    def _load_state(self):
        return load_json(self._state_path, {
            "users": {},
            "presence": {},
            "changes": [],
            "comments": {},
            "resources": {},
            "conflicts": [],
        })

    def _save_state(self):
        save_json(self._state_path, self._state)

    def _connect(self):
        if not self.db_url or not self.db_url.startswith("mongodb://"):
            return
        try:
            import pymongo
            client = pymongo.MongoClient(self.db_url, serverSelectionTimeoutMS=2000)
            client.admin.command("ping")
            self._mongo = client.get_database("ida_ai")
        except Exception:
            self._mongo = None

    def _store_change_remote(self, change):
        if self._mongo is None:
            return
        try:
            self._mongo.changes.insert_one(dict(change))
        except Exception:
            pass

    def _emit(self, event, payload):
        for callback in list(self._listeners):
            try:
                callback(event, payload)
            except Exception:
                pass

    def subscribe(self, callback):
        self._listeners.append(callback)

    def register_user(self, user_id, permissions="read-write", metadata=None, token=None):
        auth = self.authenticate(user_id, token)
        if auth.get("error"):
            raise PermissionError(auth["error"])
        permissions = auth.get("permissions") or permissions
        with self._lock:
            user = self._state["users"].get(user_id, {})
            user.update({
                "user_id": user_id,
                "permissions": permissions,
                "metadata": metadata or user.get("metadata", {}),
                "authenticated": auth.get("authenticated", False),
                "last_seen": time.time(),
            })
            self._state["users"][user_id] = user
            self._state["presence"][user_id] = {"status": "online", "last_seen": time.time()}
            self._save_state()
        return True

    def authenticate(self, user_id=None, token=None):
        user_id = user_id or self.user_id
        token = token or self.auth_token
        if not self.auth_required:
            return {"authenticated": bool(token), "permissions": self.permissions}
        entry = self.auth_tokens.get(user_id) or self.auth_tokens.get("*")
        if isinstance(entry, str):
            expected = entry
            permissions = self.permissions
        elif isinstance(entry, dict):
            expected = entry.get("token")
            permissions = entry.get("permissions", self.permissions)
        else:
            return {"error": f"user '{user_id}' is not authorized"}
        if not token or token != expected:
            return {"error": f"user '{user_id}' failed authentication"}
        return {"authenticated": True, "permissions": permissions}

    def heartbeat(self, user_id=None, status="online"):
        user_id = user_id or self.user_id
        with self._lock:
            self._state["presence"][user_id] = {"status": status, "last_seen": time.time()}
            if user_id in self._state["users"]:
                self._state["users"][user_id]["last_seen"] = time.time()
            self._save_state()

    def get_presence(self, max_age=60):
        now = time.time()
        with self._lock:
            result = {}
            for user_id, data in self._state.get("presence", {}).items():
                age = now - data.get("last_seen", 0)
                result[user_id] = {
                    "status": data.get("status", "offline") if age <= max_age else "offline",
                    "seconds_since_seen": round(age, 1),
                }
            return result

    def can_write(self, user_id=None):
        user_id = user_id or self.user_id
        user = self._state.get("users", {}).get(user_id, {})
        return user.get("permissions", self.permissions) in ("read-write", "admin")

    def can_admin(self, user_id=None):
        user_id = user_id or self.user_id
        user = self._state.get("users", {}).get(user_id, {})
        return user.get("permissions", self.permissions) == "admin"

    def apply_change(self, resource_id, field, value, base_version=None, user_id=None):
        """Apply a last-write-wins change and record conflicts deterministically."""
        user_id = user_id or self.user_id
        if not self.can_write(user_id):
            return {"error": f"user '{user_id}' is read-only"}

        with self._lock:
            resources = self._state.setdefault("resources", {})
            resource = resources.setdefault(resource_id, {"version": 0, "fields": {}})
            current_version = int(resource.get("version", 0))
            conflict = None

            if base_version is not None and int(base_version) != current_version:
                conflict = {
                    "conflict_id": str(uuid.uuid4())[:8],
                    "resource_id": resource_id,
                    "field": field,
                    "base_version": base_version,
                    "current_version": current_version,
                    "winner": user_id,
                    "policy": "last-write-wins",
                    "timestamp": time.time(),
                }
                self._state.setdefault("conflicts", []).append(conflict)

            old_value = resource.setdefault("fields", {}).get(field)
            resource["fields"][field] = value
            resource["version"] = current_version + 1

            change = {
                "change_id": str(uuid.uuid4())[:8],
                "resource_id": resource_id,
                "field": field,
                "old_value": old_value,
                "new_value": value,
                "version": resource["version"],
                "user_id": user_id,
                "timestamp": time.time(),
                "conflict": conflict,
            }
            self._state.setdefault("changes", []).append(change)
            self._save_state()

        self._store_change_remote(change)
        self._emit("change", change)
        return change

    def add_comment(self, resource_id, text, user_id=None):
        user_id = user_id or self.user_id
        if not self.can_write(user_id):
            return {"error": f"user '{user_id}' is read-only"}
        comment = {
            "comment_id": str(uuid.uuid4())[:8],
            "resource_id": resource_id,
            "text": text,
            "user_id": user_id,
            "timestamp": time.time(),
        }
        with self._lock:
            self._state.setdefault("comments", {}).setdefault(resource_id, []).append(comment)
            self._save_state()
        self._emit("comment", comment)
        return comment

    def list_comments(self, resource_id):
        with self._lock:
            return list(self._state.get("comments", {}).get(resource_id, []))

    def get_changes(self, since=0):
        with self._lock:
            return [c for c in self._state.get("changes", []) if c.get("timestamp", 0) >= since]

    def get_conflicts(self):
        with self._lock:
            return list(self._state.get("conflicts", []))

    def export_state(self):
        with self._lock:
            return json.loads(json.dumps(self._state, default=str))
