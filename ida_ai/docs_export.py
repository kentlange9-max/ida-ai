"""Static documentation export for IDA-AI workspaces."""

import json
import os
import shutil
import subprocess
import time

from .utils import ensure_dir, load_json, save_json


class DocumentationExporter:
    """Generate MkDocs-style documentation from an IDA-AI workspace."""

    def __init__(self, workspace_path):
        self.workspace_path = workspace_path
        self.docs_input = os.path.join(workspace_path, "docs")
        self.rebuild_src = os.path.join(workspace_path, "rebuild", "src")
        self.knowledge_path = os.path.join(workspace_path, "knowledge.json")
        self.site_root = os.path.join(workspace_path, "site")
        self.mkdocs_root = os.path.join(workspace_path, "mkdocs_site")

    def _read_text(self, path, max_chars=200000):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read(max_chars)
        except Exception:
            return ""

    def _copy_markdown_docs(self, out_docs):
        copied = []
        if not os.path.isdir(self.docs_input):
            return copied
        functions_dir = ensure_dir(os.path.join(out_docs, "functions"))
        for name in sorted(os.listdir(self.docs_input)):
            src = os.path.join(self.docs_input, name)
            if not os.path.isfile(src) or not name.lower().endswith((".md", ".txt")):
                continue
            stem = os.path.splitext(name)[0]
            dst_name = stem + ".md"
            dst = os.path.join(functions_dir, dst_name)
            content = self._read_text(src)
            if not name.lower().endswith(".md"):
                content = "```text\n" + content + "\n```\n"
            with open(dst, "w", encoding="utf-8") as fh:
                fh.write(content)
            copied.append(("functions/" + dst_name, stem))
        return copied

    def _write_rebuild_index(self, out_docs):
        if not os.path.isdir(self.rebuild_src):
            return None
        rows = []
        src_out = ensure_dir(os.path.join(out_docs, "reconstructed"))
        for name in sorted(os.listdir(self.rebuild_src)):
            src = os.path.join(self.rebuild_src, name)
            if not os.path.isfile(src):
                continue
            safe = name.replace(" ", "_") + ".md"
            content = self._read_text(src)
            with open(os.path.join(src_out, safe), "w", encoding="utf-8") as fh:
                fh.write(f"# {name}\n\n```text\n{content}\n```\n")
            rows.append((f"reconstructed/{safe}", name))
        return rows

    def _write_knowledge(self, out_docs):
        knowledge = load_json(self.knowledge_path, {})
        path = os.path.join(out_docs, "knowledge.md")
        lines = ["# Knowledge Base", ""]
        if not knowledge:
            lines.append("No knowledge entries found.")
        for topic, entries in sorted(knowledge.items()):
            lines.append(f"## {topic}")
            if not isinstance(entries, list):
                entries = [entries]
            for entry in entries:
                lines.append("")
                lines.append("- " + str(entry).replace("\n", "\n  "))
            lines.append("")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        return "knowledge.md"

    def generate_mkdocs(self, build=False):
        ensure_dir(self.mkdocs_root)
        out_docs = ensure_dir(os.path.join(self.mkdocs_root, "docs"))

        function_pages = self._copy_markdown_docs(out_docs)
        reconstructed = self._write_rebuild_index(out_docs) or []
        knowledge_page = self._write_knowledge(out_docs)

        index_lines = [
            "# IDA-AI Analysis Site",
            "",
            f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            "## Sections",
            "",
            "- [Knowledge Base](knowledge.md)",
        ]
        if function_pages:
            index_lines.append("- Function documentation in `functions/`")
        if reconstructed:
            index_lines.append("- Reconstructed source in `reconstructed/`")
        with open(os.path.join(out_docs, "index.md"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(index_lines) + "\n")

        nav = [{"Home": "index.md"}, {"Knowledge": knowledge_page}]
        if function_pages:
            nav.append({"Functions": [{title: page} for page, title in function_pages[:200]]})
        if reconstructed:
            nav.append({"Reconstructed": [{title: page} for page, title in reconstructed[:200]]})

        mkdocs = {
            "site_name": "IDA-AI Analysis",
            "theme": {"name": "material"},
            "nav": nav,
            "plugins": ["search"],
        }
        save_json(os.path.join(self.mkdocs_root, "mkdocs.yml"), mkdocs)

        build_result = {"status": "not_run"}
        if build:
            build_result = self.build_site()

        return {
            "mkdocs_root": self.mkdocs_root,
            "docs_dir": out_docs,
            "function_pages": len(function_pages),
            "reconstructed_pages": len(reconstructed),
            "build": build_result,
        }

    def build_site(self):
        try:
            proc = subprocess.run(
                ["mkdocs", "build", "--site-dir", self.site_root],
                cwd=self.mkdocs_root,
                capture_output=True,
                text=True,
                timeout=120,
            )
            return {
                "status": "ok" if proc.returncode == 0 else "failed",
                "site_dir": self.site_root,
                "stdout": proc.stdout[-4000:],
                "stderr": proc.stderr[-4000:],
            }
        except FileNotFoundError:
            return {"status": "mkdocs_missing", "site_dir": self.site_root}
        except Exception as e:
            return {"status": "failed", "error": str(e), "site_dir": self.site_root}

    def export_plain(self):
        ensure_dir(self.site_root)
        if os.path.isdir(self.docs_input):
            dst = os.path.join(self.site_root, "docs")
            if os.path.exists(dst):
                shutil.rmtree(dst)
            shutil.copytree(self.docs_input, dst)
        self._write_knowledge(self.site_root)
        return {"site_dir": self.site_root, "status": "ok"}

