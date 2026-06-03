"""IDA-AI Instance Pool — manages connections to multiple IDA server instances."""

import threading
import time
import os
import subprocess


# ═══ IDA INSTANCE ═══

class IDAInstance:
    def __init__(self, host, port, ida_path=None, idb_path=None):
        self.host = host
        self.port = port
        self.ida_path = ida_path
        self.idb_path = idb_path
        self.process = None         # subprocess.Popen if we launched it
        self.healthy = True
        self.request_count = 0
        self.last_used = time.time()
        self._client = None

    def get_client(self):
        if self._client is None:
            from .ida_client import IDAClient
            self._client = IDAClient(self.host, self.port)
        return self._client

    def ping(self):
        try:
            client = self.get_client()
            result = client.ping()
            self.healthy = bool(result)
            return self.healthy
        except Exception:
            self.healthy = False
            return False

    def launch(self, script_path=None, extra_args=None):
        """Launch an IDA instance when ida_path/idb_path are configured."""
        if self.process is not None and self.process.poll() is None:
            return True
        if not self.ida_path or not self.idb_path:
            return False

        args = [self.ida_path, "-A"]
        if script_path:
            args.append(f"-S{script_path} --port {self.port}")
        if extra_args:
            args.extend(extra_args)
        args.append(self.idb_path)

        self.process = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return True

    def close(self):
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None
        if self.process is not None:
            try:
                self.process.terminate()
                self.process.wait(timeout=5)
            except Exception:
                try:
                    self.process.kill()
                except Exception:
                    pass
            self.process = None

    def __repr__(self):
        status = "healthy" if self.healthy else "down"
        return f"<IDAInstance {self.host}:{self.port} {status} reqs={self.request_count}>"


# ═══ INSTANCE POOL ═══

class InstancePool:
    def __init__(self, host="127.0.0.1", base_port=13370, count=1, ida_path=None, idb_path=None, script_path=None):
        self._instances = []
        self._lock = threading.Lock()
        self._idx = 0
        self._health_thread = None
        self._stop_event = threading.Event()
        self.ida_path = ida_path
        self.idb_path = idb_path
        self.script_path = script_path

        for i in range(count):
            inst = IDAInstance(host, base_port + i, ida_path=ida_path, idb_path=idb_path)
            self._instances.append(inst)

    def launch_all(self, wait_seconds=5):
        launched = 0
        for inst in self._instances:
            try:
                if inst.launch(self.script_path):
                    launched += 1
            except Exception:
                pass
        if launched and wait_seconds:
            time.sleep(wait_seconds)
            self.health_check()
        return launched

    # ─── INSTANCE SELECTION ───

    def get_instance(self):
        with self._lock:
            if not self._instances:
                raise RuntimeError("No IDA instances configured")

            total = len(self._instances)
            # round-robin, skip unhealthy
            for _ in range(total):
                inst = self._instances[self._idx % total]
                self._idx += 1
                if inst.healthy:
                    inst.last_used = time.time()
                    inst.request_count += 1
                    return inst

            # all instances are unhealthy — return least-recently-used anyway
            # (maybe it recovered and we haven't checked yet)
            inst = min(self._instances, key=lambda i: i.last_used)
            inst.last_used = time.time()
            inst.request_count += 1
            return inst

    def get_client(self):
        return self.get_instance().get_client()

    def ping(self):
        return any(self.health_check().values())

    def execute(self, tool, params=None):
        return self.get_client().execute(tool, params or {})

    def get_info(self):
        return self.get_client().get_info()

    def get_log_dir(self):
        return self.get_client().get_log_dir()

    def close(self):
        self.shutdown()

    # ─── BATCH EXECUTION ───

    def execute_batch(self, commands):
        healthy = [i for i in self._instances if i.healthy]

        if not healthy or len(healthy) == 1:
            # single instance path — just send everything there
            inst = self.get_instance()
            return inst.get_client().execute_batch(commands)

        # split the batch across available instances
        chunk_size = max(1, len(commands) // len(healthy))
        chunks = []
        for i in range(0, len(commands), chunk_size):
            chunks.append(commands[i:i + chunk_size])

        results = [None] * len(chunks)
        errors = [None] * len(chunks)

        def _run_chunk(idx, chunk, inst):
            try:
                results[idx] = inst.get_client().execute_batch(chunk)
            except Exception as e:
                errors[idx] = e
                results[idx] = {"error": str(e), "results": []}

        threads = []
        for idx, chunk in enumerate(chunks):
            inst = healthy[idx % len(healthy)]
            t = threading.Thread(target=_run_chunk, args=(idx, chunk, inst), daemon=True)
            threads.append(t)
            t.start()

        for t in threads:
            t.join(timeout=600)

        # flatten results — each execute_batch returns a dict with "results" list
        combined = []
        for r in results:
            if r is None:
                continue
            if isinstance(r, dict):
                combined.extend(r.get("results", []))
            elif isinstance(r, list):
                combined.extend(r)

        return combined

    def get_stats(self):
        with self._lock:
            return {
                "total": len(self._instances),
                "healthy": self.healthy_count,
                "instances": [
                    {
                        "host": inst.host,
                        "port": inst.port,
                        "healthy": inst.healthy,
                        "requests": inst.request_count,
                    }
                    for inst in self._instances
                ],
            }

    # ─── HEALTH CHECKING ───

    def health_check(self):
        status = {}
        threads = []

        def _check(inst):
            alive = inst.ping()
            status[inst.port] = alive

        for inst in self._instances:
            t = threading.Thread(target=_check, args=(inst,), daemon=True)
            threads.append(t)
            t.start()

        for t in threads:
            t.join(timeout=10)

        return status

    def start_health_monitor(self, interval=30):
        if self._health_thread is not None and self._health_thread.is_alive():
            return  # already running

        self._stop_event.clear()

        def _monitor():
            while not self._stop_event.wait(timeout=interval):
                try:
                    self.health_check()
                except Exception:
                    pass

        self._health_thread = threading.Thread(target=_monitor, daemon=True, name="ida-health-monitor")
        self._health_thread.start()

    def stop_health_monitor(self):
        self._stop_event.set()
        if self._health_thread is not None:
            self._health_thread.join(timeout=5)
            self._health_thread = None

    # ─── SHUTDOWN ───

    def shutdown(self):
        self.stop_health_monitor()
        for inst in self._instances:
            try:
                inst.close()
            except Exception:
                pass

    # ─── PROPERTIES ───

    @property
    def healthy_count(self):
        return sum(1 for i in self._instances if i.healthy)

    @property
    def total_count(self):
        return len(self._instances)

    def __repr__(self):
        return f"<InstancePool {self.healthy_count}/{self.total_count} healthy>"

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.shutdown()
