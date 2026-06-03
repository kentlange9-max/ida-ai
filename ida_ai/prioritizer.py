"""IDA-AI Function Prioritizer — ranks functions by call graph importance."""

import time

try:
    import networkx as nx
    NETWORKX_AVAILABLE = True
except ImportError:
    NETWORKX_AVAILABLE = False


# ═══ DATA CLASSES ═══

class FunctionPriority:
    def __init__(self, address, name, centrality_score=0.0, pagerank_score=0.0,
                 is_entry_point=False, caller_count=0, callee_count=0,
                 size=0, complexity=0, final_score=0.0):
        self.address = address
        self.name = name
        self.centrality_score = centrality_score
        self.pagerank_score = pagerank_score
        self.is_entry_point = is_entry_point
        self.caller_count = caller_count
        self.callee_count = callee_count
        self.size = size
        self.complexity = complexity
        self.final_score = final_score

    def __repr__(self):
        return f"<FunctionPriority {self.name} @ {hex(self.address)} score={self.final_score:.4f}>"


# ═══ PRIORITIZER ═══

class FunctionPrioritizer:
    def __init__(self, ida_client):
        self.ida = ida_client
        self._graph = None          # nx.DiGraph or dict fallback {addr: [callee_addrs]}
        self._priorities = {}       # address -> FunctionPriority
        self._functions = []        # raw list_functions result
        self._addr_to_name = {}     # address -> name
        self._caller_counts = {}    # address -> number of callers
        self._callee_counts = {}    # address -> number of callees
        self._built = False

    # ─── GRAPH BUILDING ───

    def build_call_graph(self):
        functions = self._functions
        if not functions:
            return {} if not NETWORKX_AVAILABLE else nx.DiGraph()

        if NETWORKX_AVAILABLE:
            g = nx.DiGraph()
            for fn in functions:
                addr = fn.get("address") or fn.get("ea") or fn.get("start_ea")
                if addr is None:
                    continue
                g.add_node(addr, name=fn.get("name", f"sub_{addr:X}"))
            for fn in functions:
                addr = fn.get("address") or fn.get("ea") or fn.get("start_ea")
                if addr is None:
                    continue
                try:
                    result = self.ida.execute("xrefs_from", {"ea": addr})
                    refs = result.get("xrefs", []) if isinstance(result, dict) else []
                    for ref in refs:
                        callee = ref.get("to") or ref.get("address")
                        if callee is not None and callee in self._addr_to_name:
                            g.add_edge(addr, callee)
                            self._callee_counts[addr] = self._callee_counts.get(addr, 0) + 1
                            self._caller_counts[callee] = self._caller_counts.get(callee, 0) + 1
                except Exception:
                    pass
            self._graph = g
            return g
        else:
            graph = {}
            for fn in functions:
                addr = fn.get("address") or fn.get("ea") or fn.get("start_ea")
                if addr is None:
                    continue
                graph[addr] = []
                try:
                    result = self.ida.execute("xrefs_from", {"ea": addr})
                    refs = result.get("xrefs", []) if isinstance(result, dict) else []
                    for ref in refs:
                        callee = ref.get("to") or ref.get("address")
                        if callee is not None and callee in self._addr_to_name:
                            graph[addr].append(callee)
                            self._callee_counts[addr] = self._callee_counts.get(addr, 0) + 1
                            self._caller_counts[callee] = self._caller_counts.get(callee, 0) + 1
                except Exception:
                    pass
            self._graph = graph
            return graph

    # ─── CENTRALITY ───

    def calculate_centrality(self):
        if NETWORKX_AVAILABLE and isinstance(self._graph, nx.DiGraph):
            try:
                return nx.betweenness_centrality(self._graph, normalized=True)
            except Exception:
                pass
        # fallback: caller_count / total as approximation
        total = max(len(self._functions), 1)
        return {
            addr: self._caller_counts.get(addr, 0) / total
            for addr in self._addr_to_name
        }

    def calculate_pagerank(self):
        if NETWORKX_AVAILABLE and isinstance(self._graph, nx.DiGraph):
            try:
                if self._graph.number_of_edges() > 0:
                    return nx.pagerank(self._graph, alpha=0.85, max_iter=200)
            except Exception:
                pass
        # fallback: normalized xref (caller) count
        max_callers = max(self._caller_counts.values(), default=1) or 1
        return {
            addr: self._caller_counts.get(addr, 0) / max_callers
            for addr in self._addr_to_name
        }

    # ─── SCORING ───

    def _score_function(self, addr, centrality, pagerank, algorithm):
        c = centrality.get(addr, 0.0)
        p = pagerank.get(addr, 0.0)
        callers = self._caller_counts.get(addr, 0)
        callees = self._callee_counts.get(addr, 0)
        total = max(len(self._functions), 1)

        if algorithm == "centrality":
            return c
        elif algorithm == "pagerank":
            return p
        elif algorithm == "combined":
            return (c * 0.5) + (p * 0.4) + ((callers + callees) / total * 0.1)
        elif algorithm == "xref_count":
            return (callers + callees) / max(total, 1)
        else:
            return c

    def _is_unanalyzed(self, name):
        if name is None:
            return False
        lower = name.lower()
        return lower.startswith("sub_") or lower.startswith("nullsub_")

    # ─── PUBLIC API ───

    def get_priority_queue(self, algorithm="centrality"):
        if not self._built:
            self.build(algorithm)

        centrality = self.calculate_centrality()
        pagerank = self.calculate_pagerank()

        results = []
        for addr, priority in self._priorities.items():
            if not self._is_unanalyzed(priority.name):
                continue
            score = self._score_function(addr, centrality, pagerank, algorithm)
            priority.final_score = score
            results.append((addr, priority.name, score))

        results.sort(key=lambda x: x[2], reverse=True)
        return results

    def get_next_function(self, analyzed_set=None, algorithm="centrality"):
        queue = self.get_priority_queue(algorithm)
        for addr, name, score in queue:
            if analyzed_set is not None and addr in analyzed_set:
                continue
            if not self._is_unanalyzed(name):
                continue
            return (addr, name)
        return None

    def build(self, algorithm="centrality"):
        try:
            result = self.ida.execute("list_functions", {})
            if isinstance(result, dict):
                self._functions = result.get("functions", [])
            elif isinstance(result, list):
                self._functions = result
            else:
                self._functions = []
        except Exception:
            self._functions = []

        self._addr_to_name = {}
        for fn in self._functions:
            addr = fn.get("address") or fn.get("ea") or fn.get("start_ea")
            name = fn.get("name", f"sub_{addr:X}" if addr else "unknown")
            if addr is not None:
                self._addr_to_name[addr] = name

        self._caller_counts = {}
        self._callee_counts = {}

        self.build_call_graph()

        centrality = self.calculate_centrality()
        pagerank = self.calculate_pagerank()

        self._priorities = {}
        for fn in self._functions:
            addr = fn.get("address") or fn.get("ea") or fn.get("start_ea")
            if addr is None:
                continue
            name = self._addr_to_name.get(addr, f"sub_{addr:X}")
            size = fn.get("size", 0)
            callers = self._caller_counts.get(addr, 0)
            callees = self._callee_counts.get(addr, 0)
            c = centrality.get(addr, 0.0)
            p = pagerank.get(addr, 0.0)
            score = self._score_function(addr, centrality, pagerank, algorithm)
            self._priorities[addr] = FunctionPriority(
                address=addr,
                name=name,
                centrality_score=c,
                pagerank_score=p,
                is_entry_point=(callers == 0 and callees > 0),
                caller_count=callers,
                callee_count=callees,
                size=size,
                complexity=0,
                final_score=score,
            )

        self._built = True
