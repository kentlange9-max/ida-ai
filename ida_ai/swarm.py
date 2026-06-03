"""Swarm coordination for distributed IDA-AI analysis workers."""

import threading
import time
import uuid
import json

from .base import TaskQueue

try:
    import redis
    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False


# ═══ TASK ═══

class Task:
    def __init__(self, task_type, payload, priority=5):
        self.task_id = str(uuid.uuid4())
        self.task_type = task_type
        self.priority = priority
        self.payload = payload
        self.assigned_to = None
        self.status = "pending"  # pending, in_progress, completed, failed
        self.created_at = time.time()
        self.started_at = None
        self.completed_at = None
        self.result = None
        self.error = None
        self.retry_count = 0
        self.progress = {}

    def to_dict(self):
        return {
            "task_id": self.task_id,
            "task_type": self.task_type,
            "priority": self.priority,
            "payload": self.payload,
            "assigned_to": self.assigned_to,
            "status": self.status,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "result": self.result,
            "error": self.error,
            "retry_count": self.retry_count,
            "progress": self.progress,
        }

    @classmethod
    def from_dict(cls, d):
        t = cls.__new__(cls)
        t.task_id = d.get("task_id", str(uuid.uuid4()))
        t.task_type = d.get("task_type", "")
        t.priority = d.get("priority", 5)
        t.payload = d.get("payload", {})
        t.assigned_to = d.get("assigned_to")
        t.status = d.get("status", "pending")
        t.created_at = d.get("created_at", time.time())
        t.started_at = d.get("started_at")
        t.completed_at = d.get("completed_at")
        t.result = d.get("result")
        t.error = d.get("error")
        t.retry_count = d.get("retry_count", 0)
        t.progress = d.get("progress", {})
        return t


# ═══ MEMORY TASK QUEUE ═══

class MemoryTaskQueue(TaskQueue):
    """In-process task queue using threading primitives. No external deps."""

    def __init__(self):
        self._tasks = {}       # task_id -> Task
        self._pending = []     # list of task_ids sorted by priority (low number = high priority)
        self._lock = threading.Lock()

    def submit(self, task):
        with self._lock:
            self._tasks[task.task_id] = task
            self._pending.append(task.task_id)
            # keep sorted: lower priority number = claimed first (like queue priority)
            self._pending.sort(key=lambda tid: self._tasks[tid].priority)
        return task.task_id

    def claim(self, worker_id):
        with self._lock:
            for tid in self._pending:
                t = self._tasks.get(tid)
                if t and t.status == "pending":
                    t.status = "in_progress"
                    t.assigned_to = worker_id
                    t.started_at = time.time()
                    self._pending.remove(tid)
                    return t
        return None

    def complete(self, task_id, result):
        with self._lock:
            t = self._tasks.get(task_id)
            if t:
                t.status = "completed"
                t.result = result
                t.completed_at = time.time()
                if task_id in self._pending:
                    self._pending.remove(task_id)

    def fail(self, task_id, error):
        with self._lock:
            t = self._tasks.get(task_id)
            if t:
                t.error = error
                t.retry_count += 1
                if t.retry_count < 3:
                    t.status = "pending"
                    t.assigned_to = None
                    t.started_at = None
                    self._pending.append(task_id)
                    self._pending.sort(key=lambda tid: self._tasks[tid].priority)
                else:
                    t.status = "failed"
                    t.completed_at = time.time()
                    if task_id in self._pending:
                        self._pending.remove(task_id)

    def get_status(self, task_id):
        with self._lock:
            t = self._tasks.get(task_id)
            if t:
                return t.to_dict()
        return None

    def list_pending(self):
        with self._lock:
            return [self._tasks[tid].to_dict() for tid in self._pending
                    if tid in self._tasks and self._tasks[tid].status == "pending"]

    def _get_all(self):
        with self._lock:
            return dict(self._tasks)

    def _update_progress(self, task_id, progress):
        with self._lock:
            t = self._tasks.get(task_id)
            if t:
                t.progress.update(progress)

    def requeue_worker_tasks(self, worker_id, reason="worker lost"):
        count = 0
        with self._lock:
            for task_id, t in self._tasks.items():
                if t.status == "in_progress" and t.assigned_to == worker_id:
                    t.status = "pending"
                    t.assigned_to = None
                    t.started_at = None
                    t.error = reason
                    t.retry_count += 1
                    if task_id not in self._pending:
                        self._pending.append(task_id)
                    count += 1
            self._pending.sort(key=lambda tid: self._tasks[tid].priority)
        return count


# ═══ REDIS TASK QUEUE ═══

class RedisTaskQueue(TaskQueue):
    """Redis-backed task queue for distributed mode."""

    _PENDING_KEY = "ida_ai:tasks:pending"
    _TASK_PREFIX = "ida_ai:task:"

    def __init__(self, connection_url):
        if not REDIS_AVAILABLE:
            raise RuntimeError("redis package not installed")
        self._r = redis.from_url(connection_url)

    def _task_key(self, task_id):
        return self._TASK_PREFIX + task_id

    def submit(self, task):
        pipe = self._r.pipeline()
        pipe.hset(self._task_key(task.task_id), mapping={k: json.dumps(v) for k, v in task.to_dict().items()})
        # sorted set: score = priority so lower score = higher priority
        pipe.zadd(self._PENDING_KEY, {task.task_id: task.priority})
        pipe.execute()
        return task.task_id

    def _load_task(self, task_id):
        raw = self._r.hgetall(self._task_key(task_id))
        if not raw:
            return None
        d = {k.decode() if isinstance(k, bytes) else k:
             json.loads(v) for k, v in raw.items()}
        return Task.from_dict(d)

    def _save_task(self, task):
        self._r.hset(self._task_key(task.task_id),
                     mapping={k: json.dumps(v) for k, v in task.to_dict().items()})

    def claim(self, worker_id):
        # Atomically pop the lowest-score (highest priority) task
        result = self._r.zpopmin(self._PENDING_KEY, 1)
        if not result:
            return None
        task_id_raw = result[0][0]
        task_id = task_id_raw.decode() if isinstance(task_id_raw, bytes) else task_id_raw
        t = self._load_task(task_id)
        if not t:
            return None
        t.status = "in_progress"
        t.assigned_to = worker_id
        t.started_at = time.time()
        self._save_task(t)
        return t

    def complete(self, task_id, result):
        t = self._load_task(task_id)
        if t:
            t.status = "completed"
            t.result = result
            t.completed_at = time.time()
            self._save_task(t)
            self._r.zrem(self._PENDING_KEY, task_id)

    def fail(self, task_id, error):
        t = self._load_task(task_id)
        if t:
            t.error = error
            t.retry_count += 1
            if t.retry_count < 3:
                t.status = "pending"
                t.assigned_to = None
                t.started_at = None
                self._save_task(t)
                self._r.zadd(self._PENDING_KEY, {task_id: t.priority})
            else:
                t.status = "failed"
                t.completed_at = time.time()
                self._save_task(t)
                self._r.zrem(self._PENDING_KEY, task_id)

    def get_status(self, task_id):
        t = self._load_task(task_id)
        return t.to_dict() if t else None

    def list_pending(self):
        task_ids = self._r.zrange(self._PENDING_KEY, 0, -1)
        result = []
        for tid_raw in task_ids:
            tid = tid_raw.decode() if isinstance(tid_raw, bytes) else tid_raw
            t = self._load_task(tid)
            if t and t.status == "pending":
                result.append(t.to_dict())
        return result

    def _get_all_ids(self):
        pattern = self._TASK_PREFIX + "*"
        keys = self._r.keys(pattern)
        ids = []
        for k in keys:
            k_str = k.decode() if isinstance(k, bytes) else k
            ids.append(k_str[len(self._TASK_PREFIX):])
        return ids

    def _update_progress(self, task_id, progress):
        t = self._load_task(task_id)
        if t:
            t.progress.update(progress)
            self._save_task(t)

    def requeue_worker_tasks(self, worker_id, reason="worker lost"):
        count = 0
        for tid in self._get_all_ids():
            t = self._load_task(tid)
            if t and t.status == "in_progress" and t.assigned_to == worker_id:
                t.status = "pending"
                t.assigned_to = None
                t.started_at = None
                t.error = reason
                t.retry_count += 1
                self._save_task(t)
                self._r.zadd(self._PENDING_KEY, {tid: t.priority})
                count += 1
        return count


# ═══ SWARM COORDINATOR ═══

class SwarmCoordinator:
    """
    Coordinates distributed swarm workers for large-scale binary analysis.
    Supports in-process (memory) and Redis backends transparently.
    """

    WORKER_DEAD_THRESHOLD = 60  # seconds without heartbeat = dead
    _WORKER_SET = "ida_ai:workers"
    _WORKER_PREFIX = "ida_ai:worker:"

    def __init__(self, backend="memory", connection_url=None):
        if backend == "redis" and REDIS_AVAILABLE and connection_url:
            try:
                self._queue = RedisTaskQueue(connection_url)
            except Exception:
                self._queue = MemoryTaskQueue()
        else:
            self._queue = MemoryTaskQueue()

        self._workers = {}   # worker_id -> {capabilities, last_heartbeat, status}
        self._lock = threading.Lock()
        self._backend = backend

    def register_worker(self, worker_id, capabilities=None):
        with self._lock:
            self._workers[worker_id] = {
                "capabilities": capabilities or [],
                "last_heartbeat": time.time(),
                "status": "idle",
            }
        self._save_worker_remote(worker_id, "idle", capabilities or [])
        return True

    def _save_worker_remote(self, worker_id, status=None, capabilities=None):
        r = getattr(self._queue, "_r", None)
        if r is None:
            return
        try:
            key = self._WORKER_PREFIX + worker_id
            data = {
                "worker_id": worker_id,
                "last_heartbeat": time.time(),
            }
            if status is not None:
                data["status"] = status
            if capabilities is not None:
                data["capabilities"] = json.dumps(capabilities)
            r.sadd(self._WORKER_SET, worker_id)
            r.hset(key, mapping=data)
        except Exception:
            pass

    def _load_workers_remote(self):
        r = getattr(self._queue, "_r", None)
        if r is None:
            return None
        try:
            result = {}
            for raw_id in r.smembers(self._WORKER_SET):
                worker_id = raw_id.decode() if isinstance(raw_id, bytes) else raw_id
                raw = r.hgetall(self._WORKER_PREFIX + worker_id)
                data = {k.decode() if isinstance(k, bytes) else k:
                        v.decode() if isinstance(v, bytes) else v
                        for k, v in raw.items()}
                try:
                    caps = json.loads(data.get("capabilities", "[]"))
                except Exception:
                    caps = []
                result[worker_id] = {
                    "capabilities": caps,
                    "status": data.get("status", "idle"),
                    "last_heartbeat": float(data.get("last_heartbeat", 0) or 0),
                }
            return result
        except Exception:
            return None

    def submit_task(self, task_type, payload, priority=5):
        t = Task(task_type, payload, priority)
        return self._queue.submit(t)

    def claim_task(self, worker_id):
        # Update heartbeat and status on claim
        with self._lock:
            if worker_id in self._workers:
                self._workers[worker_id]["last_heartbeat"] = time.time()
                self._workers[worker_id]["status"] = "claiming"
        self._save_worker_remote(worker_id, "claiming")

        task = self._queue.claim(worker_id)

        with self._lock:
            if worker_id in self._workers:
                self._workers[worker_id]["status"] = "busy" if task else "idle"
        self._save_worker_remote(worker_id, "busy" if task else "idle")

        return task

    def report_progress(self, task_id, progress):
        try:
            self._queue._update_progress(task_id, progress)
        except Exception:
            pass

    def complete_task(self, task_id, result):
        self._queue.complete(task_id, result)
        # Mark worker idle if we can figure out who had it
        with self._lock:
            for wid, wdata in self._workers.items():
                if wdata.get("status") == "busy":
                    # Best-effort — worker should call heartbeat anyway
                    pass

    def fail_task(self, task_id, error):
        self._queue.fail(task_id, error)

    def handle_failure(self, task_id=None, worker_id=None, error="worker failure"):
        if task_id:
            self._queue.fail(task_id, error)
            return 1
        if worker_id:
            try:
                return self._queue.requeue_worker_tasks(worker_id, error)
            except Exception:
                return 0
        return 0

    def aggregate_results(self):
        results = {}
        try:
            if isinstance(self._queue, MemoryTaskQueue):
                all_tasks = self._queue._get_all()
                for tid, t in all_tasks.items():
                    if t.status == "completed" and t.result is not None:
                        results[tid] = t.result
            elif isinstance(self._queue, RedisTaskQueue):
                for tid in self._queue._get_all_ids():
                    t = self._queue._load_task(tid)
                    if t and t.status == "completed" and t.result is not None:
                        results[tid] = t.result
        except Exception:
            pass
        return results

    def get_stats(self):
        counts = {"total": 0, "pending": 0, "in_progress": 0, "completed": 0, "failed": 0}
        try:
            if isinstance(self._queue, MemoryTaskQueue):
                all_tasks = self._queue._get_all()
                for t in all_tasks.values():
                    counts["total"] += 1
                    status = t.status
                    if status in counts:
                        counts[status] += 1
            elif isinstance(self._queue, RedisTaskQueue):
                for tid in self._queue._get_all_ids():
                    t = self._queue._load_task(tid)
                    if t:
                        counts["total"] += 1
                        if t.status in counts:
                            counts[t.status] += 1
        except Exception:
            pass
        return counts

    def heartbeat(self, worker_id):
        now = time.time()
        with self._lock:
            if worker_id in self._workers:
                self._workers[worker_id]["last_heartbeat"] = now
            # Reap dead workers while we're here
            dead = [wid for wid, wdata in self._workers.items()
                    if now - wdata.get("last_heartbeat", 0) > self.WORKER_DEAD_THRESHOLD]
            for wid in dead:
                if self._workers[wid].get("status") != "dead":
                    try:
                        self._queue.requeue_worker_tasks(wid, "worker heartbeat expired")
                    except Exception:
                        pass
                self._workers[wid]["status"] = "dead"
        self._save_worker_remote(worker_id)

    def get_worker_status(self):
        now = time.time()
        remote = self._load_workers_remote()
        source = remote if remote is not None else self._workers
        with self._lock:
            result = {}
            for wid, wdata in source.items():
                age = now - wdata.get("last_heartbeat", now)
                status = "dead" if age > self.WORKER_DEAD_THRESHOLD else wdata.get("status", "idle")
                result[wid] = {
                    "capabilities": wdata.get("capabilities", []),
                    "status": status,
                    "last_heartbeat": wdata.get("last_heartbeat"),
                    "seconds_since_heartbeat": round(age, 1),
                }
            return result
