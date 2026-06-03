import json
import time
import os
import gzip
import hashlib
import uuid

# ═══ COMMIT ═══

class Commit:
    def __init__(self, message, author="agent", changes=None, parent_id=None):
        self.commit_id = str(uuid.uuid4())[:8]
        self.timestamp = time.time()
        self.message = message
        self.author = author
        self.changes = changes or []
        self.parent_id = parent_id

    def to_dict(self):
        return {
            "commit_id": self.commit_id,
            "timestamp": self.timestamp,
            "message": self.message,
            "author": self.author,
            "changes": self.changes,
            "parent_id": self.parent_id,
        }

    @classmethod
    def from_dict(cls, d):
        c = cls.__new__(cls)
        c.commit_id = d["commit_id"]
        c.timestamp = d["timestamp"]
        c.message = d["message"]
        c.author = d.get("author", "agent")
        c.changes = d.get("changes", [])
        c.parent_id = d.get("parent_id")
        return c


# ═══ IDB VERSION CONTROL ═══

class IDBVersionControl:
    def __init__(self, workspace_path):
        self.workspace = workspace_path
        self.versions_dir = os.path.join(workspace_path, "versions")
        os.makedirs(self.versions_dir, exist_ok=True)
        self._commits = []
        self._current_state = {}
        self._branches = {"main": None}
        self._current_branch = "main"
        self._tags = {}
        self._load_history()

    def _load_history(self):
        history_path = os.path.join(self.versions_dir, "history.json")
        if os.path.exists(history_path):
            try:
                with open(history_path, "r") as f:
                    data = json.load(f)
                self._commits = [Commit.from_dict(c) for c in data.get("commits", [])]
                self._branches = data.get("branches", {"main": None})
                self._current_branch = data.get("current_branch", "main")
                self._tags = data.get("tags", {})
                head = self._branches.get(self._current_branch)
                if head:
                    self._current_state = self._load_snapshot(head)
            except Exception:
                pass

    def _save_history(self):
        history_path = os.path.join(self.versions_dir, "history.json")
        data = {
            "commits": [c.to_dict() for c in self._commits],
            "branches": self._branches,
            "current_branch": self._current_branch,
            "tags": self._tags,
        }
        with open(history_path, "w") as f:
            json.dump(data, f, indent=2)

    def _head_commit_id(self):
        return self._branches.get(self._current_branch)

    def _get_commit(self, commit_id):
        for c in self._commits:
            if c.commit_id == commit_id:
                return c
        return None

    def _snapshot_path(self, commit_id):
        return os.path.join(self.versions_dir, f"{commit_id}.snapshot.gz")

    def _checksum_path(self, commit_id):
        return self._snapshot_path(commit_id) + ".sha256"

    def _save_snapshot(self, commit_id, state):
        path = self._snapshot_path(commit_id)
        data = self._compress(state)
        with open(path, "wb") as f:
            f.write(data)
        with open(self._checksum_path(commit_id), "w") as f:
            f.write(hashlib.sha256(data).hexdigest())

    def _load_snapshot(self, commit_id):
        path = self._snapshot_path(commit_id)
        if not os.path.exists(path):
            return {}
        with open(path, "rb") as f:
            return self._decompress(f.read())

    def snapshot_state(self, ida_client):
        state = {}
        try:
            result = ida_client.execute("list_functions", {})
            funcs = result.get("result", []) if isinstance(result, dict) else []
        except Exception:
            funcs = []

        for fn in funcs:
            addr = fn.get("address") or fn.get("ea")
            if addr is None:
                continue
            addr_key = hex(addr) if isinstance(addr, int) else str(addr)
            state[addr_key] = {
                "name": fn.get("name", ""),
                "type": fn.get("type", ""),
                "comment": fn.get("comment", ""),
            }
        return state

    def _diff_states(self, old_state, new_state):
        changes = []
        all_keys = set(old_state.keys()) | set(new_state.keys())
        for addr in all_keys:
            old = old_state.get(addr, {})
            new = new_state.get(addr, {})
            if old != new:
                changes.append({
                    "type": "modify" if (addr in old_state and addr in new_state) else ("add" if addr in new_state else "remove"),
                    "address": addr,
                    "old_value": old,
                    "new_value": new,
                })
        return changes

    def commit(self, message, ida_client=None, author="agent"):
        parent_id = self._head_commit_id()

        if ida_client:
            new_state = self.snapshot_state(ida_client)
        else:
            new_state = dict(self._current_state)

        old_state = {}
        if parent_id:
            old_state = self._load_snapshot(parent_id)

        changes = self._diff_states(old_state, new_state)

        c = Commit(message=message, author=author, changes=changes, parent_id=parent_id)
        self._commits.append(c)
        self._branches[self._current_branch] = c.commit_id
        self._current_state = new_state
        self._save_snapshot(c.commit_id, new_state)
        self._save_history()
        return c.commit_id

    def log(self, limit=20):
        results = []
        # Walk commit chain from HEAD
        commit_id = self._head_commit_id()
        count = 0
        while commit_id and count < limit:
            c = self._get_commit(commit_id)
            if not c:
                break
            results.append(c.to_dict())
            commit_id = c.parent_id
            count += 1
        return results

    def diff(self, commit_id1, commit_id2=None):
        snap1 = self._load_snapshot(commit_id1)
        if commit_id2:
            snap2 = self._load_snapshot(commit_id2)
        else:
            snap2 = dict(self._current_state)
        return self._diff_states(snap1, snap2)

    def rollback(self, commit_id, ida_client=None, apply=False, fields=None, addresses=None):
        target_snap = self._load_snapshot(commit_id)
        if not target_snap:
            return []
        current_snap = dict(self._current_state)
        # Return inverse changes: what needs to be applied to get back to target
        changes = self._diff_states(current_snap, target_snap)
        changes = self._filter_changes(changes, fields=fields, addresses=addresses)
        applied = []
        if apply and ida_client:
            applied = self.apply_changes(ida_client, changes)
        if not fields and not addresses:
            self._current_state = target_snap
            self._branches[self._current_branch] = commit_id
            self._save_history()
        if apply and ida_client:
            return {"changes": changes, "applied": applied}
        return changes

    def _filter_changes(self, changes, fields=None, addresses=None):
        if not fields and not addresses:
            return changes
        wanted_fields = set(fields or [])
        wanted_addresses = set()
        for addr in addresses or []:
            wanted_addresses.add(hex(addr) if isinstance(addr, int) else str(addr))
        filtered = []
        for change in changes:
            if wanted_addresses and change.get("address") not in wanted_addresses:
                continue
            old_value = change.get("old_value", {}) or {}
            new_value = change.get("new_value", {}) or {}
            if wanted_fields:
                old_value = {k: v for k, v in old_value.items() if k in wanted_fields}
                new_value = {k: v for k, v in new_value.items() if k in wanted_fields}
                if old_value == new_value:
                    continue
                change = dict(change)
                change["old_value"] = old_value
                change["new_value"] = new_value
            filtered.append(change)
        return filtered

    def apply_changes(self, ida_client, changes):
        """Apply name/type/comment changes to IDA using existing mutation tools."""
        applied = []
        for change in changes:
            addr = change.get("address")
            target = change.get("new_value", {}) or {}
            old = change.get("old_value", {}) or {}
            if not addr or change.get("type") == "remove":
                continue

            if target.get("name") and target.get("name") != old.get("name"):
                try:
                    applied.append(ida_client.execute("rename_function", {
                        "ea": addr,
                        "name": target.get("name"),
                    }))
                except Exception as e:
                    applied.append({"tool": "rename_function", "result": f"ERROR: {e}"})

            if target.get("type") and target.get("type") != old.get("type"):
                try:
                    applied.append(ida_client.execute("set_func_type", {
                        "ea": addr,
                        "decl": target.get("type"),
                    }))
                except Exception as e:
                    applied.append({"tool": "set_func_type", "result": f"ERROR: {e}"})

            if target.get("comment") and target.get("comment") != old.get("comment"):
                try:
                    applied.append(ida_client.execute("add_comment", {
                        "ea": addr,
                        "comment": target.get("comment"),
                    }))
                except Exception as e:
                    applied.append({"tool": "add_comment", "result": f"ERROR: {e}"})
        return applied

    def blame(self, address):
        addr_key = hex(address) if isinstance(address, int) else str(address)
        result = None
        commit_id = self._head_commit_id()
        while commit_id:
            c = self._get_commit(commit_id)
            if not c:
                break
            for change in c.changes:
                if change.get("address") == addr_key:
                    result = {
                        "commit_id": c.commit_id,
                        "message": c.message,
                        "author": c.author,
                        "timestamp": c.timestamp,
                        "change": change,
                    }
                    break
            if result:
                break
            commit_id = c.parent_id
        return result

    def create_branch(self, branch_name):
        if branch_name in self._branches:
            raise ValueError(f"Branch '{branch_name}' already exists")
        self._branches[branch_name] = self._head_commit_id()
        self._save_history()
        return branch_name

    def checkout_branch(self, branch_name):
        if branch_name not in self._branches:
            raise ValueError(f"Branch '{branch_name}' does not exist")
        self._current_branch = branch_name
        head = self._head_commit_id()
        if head:
            self._current_state = self._load_snapshot(head)
        self._save_history()
        return branch_name

    def tag(self, tag_name, commit_id=None):
        if commit_id is None:
            commit_id = self._head_commit_id()
        if not commit_id:
            raise ValueError("No commits to tag")
        self._tags[tag_name] = commit_id
        self._save_history()
        return tag_name

    def list_snapshots(self, limit=50):
        rows = []
        for c in reversed(self._commits[-limit:]):
            path = self._snapshot_path(c.commit_id)
            checksum_path = self._checksum_path(c.commit_id)
            size = os.path.getsize(path) if os.path.exists(path) else 0
            rows.append({
                "commit_id": c.commit_id,
                "timestamp": c.timestamp,
                "message": c.message,
                "author": c.author,
                "branch": self._branch_for_commit(c.commit_id),
                "size": size,
                "changes": len(c.changes),
                "checksum": self._read_checksum(checksum_path),
                "exists": os.path.exists(path),
            })
        return rows

    def _branch_for_commit(self, commit_id):
        names = [name for name, head in self._branches.items() if head == commit_id]
        return ",".join(names)

    def _read_checksum(self, path):
        try:
            with open(path, "r") as f:
                return f.read().strip()
        except Exception:
            return None

    def verify_snapshot(self, commit_id=None):
        commit_ids = [commit_id] if commit_id else [c.commit_id for c in self._commits]
        results = []
        ok = True
        for cid in commit_ids:
            path = self._snapshot_path(cid)
            checksum = self._read_checksum(self._checksum_path(cid))
            item = {"commit_id": cid, "exists": os.path.exists(path), "checksum": checksum, "ok": False}
            if not os.path.exists(path):
                item["error"] = "snapshot missing"
                ok = False
                results.append(item)
                continue
            with open(path, "rb") as f:
                data = f.read()
            actual = hashlib.sha256(data).hexdigest()
            item["actual_checksum"] = actual
            if checksum and checksum != actual:
                item["error"] = "checksum mismatch"
                ok = False
            else:
                try:
                    self._decompress(data)
                    item["ok"] = True
                    if not checksum:
                        item["warning"] = "checksum missing"
                        with open(self._checksum_path(cid), "w") as f:
                            f.write(actual)
                        item["checksum"] = actual
                except Exception as e:
                    item["error"] = str(e)
                    ok = False
            results.append(item)
        return {"ok": ok, "snapshots": results}

    def prune_snapshots(self, max_count=50, max_age_days=30):
        now = time.time()
        keep = set()
        ordered = sorted(self._commits, key=lambda c: c.timestamp, reverse=True)
        for c in ordered[:int(max_count or 50)]:
            keep.add(c.commit_id)
        for c in ordered:
            if max_age_days is not None and now - c.timestamp <= int(max_age_days) * 86400:
                keep.add(c.commit_id)
        removed = []
        retained_commits = []
        for c in self._commits:
            if c.commit_id in keep or c.commit_id == self._head_commit_id():
                retained_commits.append(c)
                continue
            for path in (self._snapshot_path(c.commit_id), self._checksum_path(c.commit_id)):
                try:
                    if os.path.exists(path):
                        os.remove(path)
                except Exception:
                    pass
            removed.append(c.commit_id)
        if removed:
            self._commits = retained_commits
            for name, cid in list(self._tags.items()):
                if cid in removed:
                    del self._tags[name]
            self._save_history()
        return {"removed": removed, "kept": len(retained_commits)}

    def _compress(self, data):
        return gzip.compress(json.dumps(data).encode())

    def _decompress(self, data):
        return json.loads(gzip.decompress(data))
