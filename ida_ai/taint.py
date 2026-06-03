import re
import json
import time

# ═══ TAINT SOURCES & SINKS ═══

TAINT_SOURCES = {
    "recv": "network_input",
    "read": "file_input",
    "fread": "file_input",
    "fgets": "file_input",
    "gets": "stdin_input",
    "scanf": "stdin_input",
    "getenv": "env_input",
    "RegQueryValueEx": "registry_input",
    "ReadFile": "file_input",
    "WSARecv": "network_input",
    "InternetReadFile": "network_input",
}

TAINT_SINKS = {
    "memcpy": "buffer_overflow",
    "strcpy": "buffer_overflow",
    "strcat": "buffer_overflow",
    "sprintf": "format_string",
    "system": "command_injection",
    "exec": "command_injection",
    "execve": "command_injection",
    "ShellExecute": "command_injection",
    "WinExec": "command_injection",
    "VirtualAlloc": "code_injection",
    "WriteProcessMemory": "code_injection",
}

_RISK_MAP = {
    "command_injection": "critical",
    "code_injection": "critical",
    "buffer_overflow": "high",
    "format_string": "high",
}


# ═══ TAINT STATE ═══

class TaintState:
    def __init__(self):
        self.tainted_vars = {}
        self.propagation_log = []

    def mark_tainted(self, var, label):
        self.tainted_vars[var] = label
        self.propagation_log.append({"action": "mark", "var": var, "label": label})

    def is_tainted(self, var):
        return var in self.tainted_vars

    def propagate(self, dest, src, insn=None):
        if self.is_tainted(src):
            label = self.tainted_vars[src]
            self.tainted_vars[dest] = label
            self.propagation_log.append({
                "action": "propagate",
                "from": src,
                "to": dest,
                "label": label,
                "insn": insn,
            })
            return True
        return False

    def to_dict(self):
        return {
            "tainted_vars": self.tainted_vars,
            "propagation_log": self.propagation_log,
        }


# ═══ TAINT FLOW ═══

class TaintFlow:
    def __init__(self, source_func, source_label, sink_func, sink_type, path=None):
        self.source_func = source_func
        self.source_label = source_label
        self.sink_func = sink_func
        self.sink_type = sink_type
        self.path = path or []
        self.risk_level = self._calculate_risk()

    def _calculate_risk(self):
        return _RISK_MAP.get(self.sink_type, "medium")

    def to_dict(self):
        return {
            "source_func": self.source_func,
            "source_label": self.source_label,
            "sink_func": self.sink_func,
            "sink_type": self.sink_type,
            "path": self.path,
            "risk_level": self.risk_level,
        }


# ═══ TAINT TRACKER ═══

# Regex to find assignment: variable = some_func(...)
_ASSIGN_RE = re.compile(r'(\w+)\s*=\s*(\w+)\s*\(')
# Regex to find a bare function call: func_name(...)
_CALL_RE = re.compile(r'\b(\w+)\s*\(([^)]*)\)')


class TaintTracker:
    def __init__(self, ida_client=None, policies=None, max_lines=10000):
        self.ida = ida_client
        policies = policies or {}
        self.sources = dict(TAINT_SOURCES)
        self.sources.update(policies.get("sources", {}))
        self.sinks = dict(TAINT_SINKS)
        self.sinks.update(policies.get("sinks", {}))
        self.max_lines = int(max_lines or 10000)
        self._sources = {}
        self._sinks = {}
        self._flows = []
        self._analyzed = set()

    def mark_source(self, address, label):
        self._sources[address] = label

    def mark_sink(self, address, sink_type):
        self._sinks[address] = sink_type

    def analyze_function(self, func_address, decomp_text):
        if func_address in self._analyzed:
            return []
        self._analyzed.add(func_address)

        state = TaintState()
        flows = []
        lines = decomp_text.splitlines()[:self.max_lines]

        for line in lines:
            stripped = line.strip()

            # Check for source calls — mark return value as tainted
            for src_name, src_label in self.sources.items():
                # Assignment from source: var = source(...)
                m = re.match(r'(\w+)\s*=\s*' + re.escape(src_name) + r'\s*\(', stripped)
                if m:
                    ret_var = m.group(1)
                    state.mark_tainted(ret_var, src_label)
                    continue

                # Source used as arg directly in sink — handled below
                # But also handle: buf passed by pointer as first arg
                # e.g. recv(sock, buf, ...) — buf is arg1
                m2 = re.match(re.escape(src_name) + r'\s*\(([^)]*)\)', stripped)
                if m2:
                    args_str = m2.group(1)
                    args = [a.strip() for a in args_str.split(',')]
                    # Second arg is usually the buffer (recv, read, fread, ReadFile)
                    if len(args) >= 2:
                        buf_var = re.sub(r'[^a-zA-Z0-9_]', '', args[1])
                        if buf_var:
                            state.mark_tainted(buf_var, src_label)

            # Simple taint propagation: dest = src (or dest = expr involving src)
            m = _ASSIGN_RE.match(stripped)
            if m:
                dest_var = m.group(1)
                called_fn = m.group(2)
                # Skip if called_fn itself is a known source (already handled above)
                if called_fn not in self.sources:
                    # Try to propagate if rhs references a tainted var
                    for tv in list(state.tainted_vars.keys()):
                        if tv in stripped:
                            state.propagate(dest_var, tv, insn=stripped)
                            break
            else:
                # Plain propagation: dest = tainted_var (no function call)
                assign_plain = re.match(r'(\w+)\s*=\s*(.+);', stripped)
                if assign_plain:
                    dest_var = assign_plain.group(1)
                    rhs = assign_plain.group(2)
                    for tv in list(state.tainted_vars.keys()):
                        if re.search(r'\b' + re.escape(tv) + r'\b', rhs):
                            state.propagate(dest_var, tv, insn=stripped)
                            break

            # Check for sink calls — see if any tainted var is an argument
            for sink_name, sink_type in self.sinks.items():
                m = re.search(re.escape(sink_name) + r'\s*\(([^)]*)\)', stripped)
                if m:
                    args_str = m.group(1)
                    args = [a.strip() for a in args_str.split(',')]
                    for arg in args:
                        arg_clean = re.sub(r'[^a-zA-Z0-9_]', '', arg)
                        if state.is_tainted(arg_clean):
                            label = state.tainted_vars[arg_clean]
                            flow = TaintFlow(
                                source_func=hex(func_address),
                                source_label=label,
                                sink_func=sink_name,
                                sink_type=sink_type,
                                path=state.propagation_log[:],
                            )
                            flows.append(flow)
                            self._flows.append(flow)
                            break

        return flows

    def analyze_binary(self, func_list, limit=None):
        all_flows = []
        for func in func_list[:int(limit or len(func_list))]:
            addr = func.get("address") or func.get("ea")
            if addr is None:
                continue
            decomp = ""
            if self.ida:
                try:
                    result = self.ida.execute("decompile", {"ea": addr})
                    decomp = result.get("result", "") if isinstance(result, dict) else ""
                except Exception:
                    pass
            if decomp:
                flows = self.analyze_function(addr, decomp)
                all_flows.extend(flows)
        return all_flows

    def get_taint_flows(self):
        return self._flows

    def get_risk_summary(self):
        summary = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for flow in self._flows:
            level = flow.risk_level
            if level in summary:
                summary[level] += 1
            else:
                summary["medium"] += 1
        return summary

    def visualize(self):
        lines = ["graph TD"]
        seen = set()
        for idx, flow in enumerate(self._flows, 1):
            src = re.sub(r'[^a-zA-Z0-9_]', '_', flow.source_func)
            snk = re.sub(r'[^a-zA-Z0-9_]', '_', flow.sink_func)
            src_node = f"{src}_{idx}"
            snk_node = f"{snk}_{idx}"
            label = flow.risk_level.upper()
            edge = f'{src_node}["{flow.source_func}: {flow.source_label}"] -->|{label}| {snk_node}["{flow.sink_func}: {flow.sink_type}"]'
            if edge not in seen:
                lines.append(f"  {edge}")
                seen.add(edge)
        return "\n".join(lines)

    def generate_report(self):
        lines = ["# Taint Analysis Report", ""]
        summary = self.get_risk_summary()
        lines.append("## Risk Summary")
        lines.append(f"- Critical: {summary['critical']}")
        lines.append(f"- High: {summary['high']}")
        lines.append(f"- Medium: {summary['medium']}")
        lines.append(f"- Low: {summary['low']}")
        lines.append("")
        lines.append(f"**Total flows detected: {len(self._flows)}**")
        lines.append("")

        if not self._flows:
            lines.append("_No taint flows detected._")
            return "\n".join(lines)

        lines.append("## Taint Flows")
        lines.append("")
        for i, flow in enumerate(self._flows, 1):
            lines.append(f"### Flow {i} — [{flow.risk_level.upper()}]")
            lines.append(f"- **Source**: `{flow.source_func}` ({flow.source_label})")
            lines.append(f"- **Sink**: `{flow.sink_func}` ({flow.sink_type})")
            if flow.path:
                lines.append(f"- **Propagation steps**: {len(flow.path)}")
            lines.append("")

        lines.append("## Mermaid Flow Graph")
        lines.append("")
        lines.append("```mermaid")
        lines.append(self.visualize())
        lines.append("```")

        return "\n".join(lines)
