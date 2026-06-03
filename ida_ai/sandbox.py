"""Optional sandbox helpers for dry-running LLM-generated code."""

import ast
import os
import subprocess
import tempfile
import time

from .utils import ensure_dir


BLOCKED_IMPORTS = {
    "socket", "requests", "urllib", "http", "ftplib", "paramiko",
    "subprocess", "multiprocessing", "ctypes", "winreg",
}

BLOCKED_CALLS = {
    "open", "exec", "eval", "compile", "__import__", "input",
}


class SandboxResult(dict):
    pass


class Sandbox:
    def __init__(self, workspace_path, backend="restrictedpython", timeout=5):
        self.workspace_path = workspace_path
        self.backend = backend
        self.timeout = timeout
        self.log_dir = ensure_dir(os.path.join(workspace_path, "sandbox_logs"))

    def _log(self, name, content):
        path = os.path.join(self.log_dir, f"{int(time.time())}_{name}.log")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return path

    def analyze_python(self, code):
        issues = []
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            return {"safe": False, "issues": [f"syntax error: {e}"]}

        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                else:
                    names = [(node.module or "").split(".")[0]]
                for name in names:
                    if name in BLOCKED_IMPORTS:
                        issues.append(f"blocked import: {name}")
            elif isinstance(node, ast.Call):
                fn = node.func
                if isinstance(fn, ast.Name) and fn.id in BLOCKED_CALLS:
                    issues.append(f"blocked call: {fn.id}")
                elif isinstance(fn, ast.Attribute) and fn.attr in {"system", "popen", "remove", "unlink", "rmdir"}:
                    issues.append(f"blocked attribute call: {fn.attr}")
        return {"safe": not issues, "issues": issues}

    def run_python(self, code, dry_run=True):
        analysis = self.analyze_python(code)
        if dry_run or not analysis["safe"]:
            log_path = self._log("dry_run", code + "\n\nAnalysis:\n" + "\n".join(analysis["issues"]))
            return SandboxResult({
                "backend": "restrictedpython",
                "dry_run": True,
                "safe": analysis["safe"],
                "issues": analysis["issues"],
                "log": log_path,
            })

        with tempfile.TemporaryDirectory(dir=self.workspace_path) as td:
            script = os.path.join(td, "snippet.py")
            with open(script, "w", encoding="utf-8") as fh:
                fh.write(code)
            try:
                proc = subprocess.run(
                    ["python", script],
                    cwd=td,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                )
                log_path = self._log("run", (proc.stdout or "") + "\n--- STDERR ---\n" + (proc.stderr or ""))
                return SandboxResult({
                    "backend": "restrictedpython",
                    "dry_run": False,
                    "safe": True,
                    "returncode": proc.returncode,
                    "stdout": proc.stdout[-4000:],
                    "stderr": proc.stderr[-4000:],
                    "log": log_path,
                })
            except subprocess.TimeoutExpired:
                log_path = self._log("timeout", code)
                return SandboxResult({
                    "backend": "restrictedpython",
                    "dry_run": False,
                    "safe": False,
                    "issues": [f"timeout after {self.timeout}s"],
                    "log": log_path,
                })

    def run_docker(self, code, image="python:3.11-slim", dry_run=True):
        if dry_run:
            log_path = self._log("docker_dry_run", code)
            return SandboxResult({"backend": "docker", "dry_run": True, "safe": True, "log": log_path})
        with tempfile.TemporaryDirectory(dir=self.workspace_path) as td:
            script = os.path.join(td, "snippet.py")
            with open(script, "w", encoding="utf-8") as fh:
                fh.write(code)
            cmd = [
                "docker", "run", "--rm",
                "--network=none",
                "--cpus=1",
                "--memory=512m",
                "-v", f"{td}:/work:ro",
                "-w", "/work",
                image,
                "python", "snippet.py",
            ]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
                log_path = self._log("docker_run", (proc.stdout or "") + "\n--- STDERR ---\n" + (proc.stderr or ""))
                return SandboxResult({
                    "backend": "docker",
                    "dry_run": False,
                    "safe": proc.returncode == 0,
                    "returncode": proc.returncode,
                    "stdout": proc.stdout[-4000:],
                    "stderr": proc.stderr[-4000:],
                    "log": log_path,
                })
            except Exception as e:
                log_path = self._log("docker_error", str(e))
                return SandboxResult({"backend": "docker", "dry_run": False, "safe": False, "issues": [str(e)], "log": log_path})

    def run(self, code, language="python", dry_run=True):
        if language.lower() not in ("python", "py"):
            log_path = self._log("unsupported", code)
            return SandboxResult({"safe": False, "issues": [f"unsupported language: {language}"], "log": log_path})
        if self.backend == "docker":
            return self.run_docker(code, dry_run=dry_run)
        return self.run_python(code, dry_run=dry_run)

