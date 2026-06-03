"""
Swarm workers for multi-threaded modes: freeroam, rebuild, schema, database.
Each function runs in a background thread and communicates via signals.
"""
import time
import json
import threading
import traceback


def run_freeroam(signals, groq, ida, num_workers=10):
    """Freeroam swarm: analyze all sub_ functions autonomously."""
    import concurrent.futures
    import queue
    from ida_ai.agent import Agent

    try:
        import chromadb
        chroma_client = chromadb.PersistentClient(path="./chroma_db")
        chroma_coll = chroma_client.get_or_create_collection(name="ida_functions")
    except Exception:
        chroma_coll = None

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=num_workers)
    futures_map = {}
    worker_ids = queue.Queue()
    for i in range(num_workers):
        worker_ids.put(i)

    worker_status = {i: {"target": "Idle", "status": "Waiting...", "turn": 0} for i in range(num_workers)}
    total = [0]
    analyzed = [0]

    def analyze_one(t, wid):
        worker_status[wid] = {"target": t["name"], "status": "Initializing...", "turn": 0}
        signals.swarm_update.emit(dict(worker_status))

        worker = Agent(groq_client=groq, ida_client=ida)
        worker.autonomous = True
        worker.max_turns = 30

        def _on_summary(msg):
            worker_status[wid]["status"] = "✓ Done"
            if chroma_coll:
                try:
                    chroma_coll.upsert(
                        documents=[msg],
                        metadatas=[{"original_name": t["name"], "ea": hex(t.get("ea", 0))}],
                        ids=[hex(t.get("ea", 0))]
                    )
                except Exception:
                    pass

        worker.on("status", lambda msg, _w=wid: _update_worker(worker_status, _w, "status", msg, signals))
        worker.on("error", lambda msg, _w=wid: _update_worker(worker_status, _w, "status", f"ERR: {msg}", signals))
        worker.on("summary", _on_summary)
        worker.on("commands", lambda cmds, _w=wid: _update_worker(worker_status, _w, "turn", worker.turn, signals))
        worker.on("thinking", lambda ctx, _w=wid: _update_worker(worker_status, _w, "status", "Thinking...", signals))
        for evt in ["results", "final_answer"]:
            worker.on(evt, lambda *a: None)

        prompt = (
            f"FREEROAM TARGET: Please deeply analyze the function `{t['name']}` at address `{t.get('ea', 0):#x}`. "
            "Before starting, consider using 'search_knowledge' to recall any relevant global structs or facts. "
            "Decompile it, rename it, define/apply structs, add comments, and finally use the 'write_document' tool to generate a markdown file. "
            "If you discover a critical global fact, use 'save_knowledge' to remember it. "
            "Set done=true when you have fully documented this specific function."
        )
        try:
            worker.chat(prompt)
        finally:
            time.sleep(1)
            worker_status[wid] = {"target": "Idle", "status": "Waiting...", "turn": 0}
            signals.swarm_update.emit(dict(worker_status))
            worker_ids.put(wid)

    try:
        funcs = ida.execute("list_functions", {})
        if isinstance(funcs, dict) and "result" in funcs:
            funcs = funcs["result"]
        total[0] = len(funcs)
        available = [f for f in funcs if str(f.get("name", "")).startswith("sub_")]
        analyzed[0] = total[0] - len(available)
        signals.swarm_progress.emit(analyzed[0], total[0])

        while available or futures_map:
            while len(futures_map) < num_workers and available and not worker_ids.empty():
                t = available.pop(0)
                wid = worker_ids.get()
                fut = executor.submit(analyze_one, t, wid)
                futures_map[fut] = t

            if futures_map:
                done, _ = concurrent.futures.wait(futures_map.keys(), return_when=concurrent.futures.FIRST_COMPLETED)
                for d in done:
                    futures_map.pop(d)
                    try:
                        d.result()
                        analyzed[0] += 1
                    except Exception:
                        pass
                    signals.swarm_progress.emit(analyzed[0], total[0])

        signals.status.emit("🎉 Freeroam complete! All functions analyzed.")
    except Exception as e:
        signals.error.emit(f"Freeroam error: {e}")
    finally:
        signals.done.emit()


def run_rebuild(signals, groq, ida, num_workers=5, language="C++", description=""):
    """Rebuild swarm: reconstruct source code from binary."""
    import concurrent.futures
    import queue
    import os
    from ida_ai.agent import Agent

    ext_map = {"c++": "cpp", "cpp": "cpp", "c": "c", "rust": "rs", "python": "py", "go": "go"}
    file_ext = "cpp"
    for k, v in ext_map.items():
        if k in language.lower():
            file_ext = v
            break

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=num_workers)
    futures_map = {}
    worker_ids = queue.Queue()
    for i in range(num_workers):
        worker_ids.put(i)

    worker_status = {i: {"target": "Idle", "status": "Waiting...", "turn": 0} for i in range(num_workers)}
    rebuilt = [0]
    failed = [0]
    total = [0]

    def _prefetch(func_entry):
        ea = func_entry.get("ea", 0)
        data = {"name": func_entry["name"], "ea": ea, "size": func_entry.get("size", 0)}
        for tool, key, params in [
            ("decompile", "decompiled", {"ea": ea}),
            ("xrefs_to", "xrefs_to", {"ea": ea}),
            ("xrefs_from", "xrefs_from", {"ea": ea}),
            ("strings_in_func", "strings", {"ea": ea}),
        ]:
            try:
                r = ida.execute(tool, params)
                raw = r.get("result", r) if isinstance(r, dict) else r
                text = json.dumps(raw, default=str) if isinstance(raw, (list, dict)) else str(raw)
                data[key] = text[:6000]
            except Exception as e:
                data[key] = f"UNAVAILABLE ({e})"
        return data

    def rebuild_one(func_entry, wid):
        worker_status[wid] = {"target": func_entry["name"], "status": "Pre-fetching...", "turn": 0}
        signals.swarm_update.emit(dict(worker_status))
        try:
            data = _prefetch(func_entry)
            if data.get("decompiled", "").startswith("ERROR:"):
                worker_status[wid]["status"] = "Skipped (no decomp)"
                signals.swarm_update.emit(dict(worker_status))
                return "skipped"

            worker_status[wid]["status"] = "Reconstructing..."
            signals.swarm_update.emit(dict(worker_status))

            worker = Agent(groq_client=groq, ida_client=ida)
            worker.autonomous = True
            worker.max_turns = 20

            worker.on("status", lambda msg, _w=wid: _update_worker(worker_status, _w, "status", msg, signals))
            worker.on("error", lambda msg, _w=wid: _update_worker(worker_status, _w, "status", f"ERR: {msg}", signals))
            worker.on("commands", lambda cmds, _w=wid: _update_worker(worker_status, _w, "turn", worker.turn, signals))
            for evt in ["thinking", "results", "final_answer", "summary"]:
                worker.on(evt, lambda *a: None)

            safe_name = func_entry["name"].replace(":", "_").replace("<", "_").replace(">", "_").replace("*", "_")
            prompt = (
                f"REBUILD TARGET: Reconstruct `{data['name']}` (addr {data['ea']:#x}) in **{language}**.\n\n"
                f"APP CONTEXT: {description}\n\n"
                f"═══ DECOMPILED ═══\n{data['decompiled']}\n\n"
                f"═══ XREFS TO ═══\n{data['xrefs_to']}\n\n"
                f"═══ XREFS FROM ═══\n{data['xrefs_from']}\n\n"
                f"═══ STRINGS ═══\n{data['strings']}\n\n"
                f"Reconstruct faithfully in {language}. "
                f"Use write_source with filename=\"{safe_name}.{file_ext}\", subdir=\"src\". "
                "Set done=true after saving."
            )
            worker.chat(prompt)
            return "ok"
        finally:
            time.sleep(0.5)
            worker_status[wid] = {"target": "Idle", "status": "Waiting...", "turn": 0}
            signals.swarm_update.emit(dict(worker_status))
            worker_ids.put(wid)

    try:
        funcs = ida.execute("list_functions", {})
        if isinstance(funcs, dict) and "result" in funcs:
            funcs = funcs["result"]
        targets = [f for f in funcs if f.get("size", 0) >= 16]
        total[0] = len(targets)
        signals.swarm_progress.emit(0, total[0])

        while targets or futures_map:
            while len(futures_map) < num_workers and targets and not worker_ids.empty():
                t = targets.pop(0)
                wid = worker_ids.get()
                fut = executor.submit(rebuild_one, t, wid)
                futures_map[fut] = t

            if futures_map:
                done, _ = concurrent.futures.wait(futures_map.keys(), timeout=1.0, return_when=concurrent.futures.FIRST_COMPLETED)
                for d in done:
                    futures_map.pop(d)
                    try:
                        d.result()
                        rebuilt[0] += 1
                    except Exception:
                        failed[0] += 1
                    signals.swarm_progress.emit(rebuilt[0], total[0])

        signals.status.emit(f"🎉 Rebuild complete! {rebuilt[0]} functions reconstructed, {failed[0]} failed.")
    except Exception as e:
        signals.error.emit(f"Rebuild error: {e}")
    finally:
        signals.done.emit()


def run_schema(signals, groq, ida, num_workers=5):
    """Schema recovery swarm."""
    import concurrent.futures
    import queue
    from ida_ai.agent import Agent

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=num_workers)
    futures_map = {}
    worker_ids = queue.Queue()
    for i in range(num_workers):
        worker_ids.put(i)

    worker_status = {i: {"target": "Idle", "status": "Waiting...", "turn": 0} for i in range(num_workers)}
    scanned = [0]
    found = [0]

    def analyze_schema(func_entry, wid):
        worker_status[wid] = {"target": func_entry["name"], "status": "Detecting...", "turn": 0}
        signals.swarm_update.emit(dict(worker_status))

        worker = Agent(groq_client=groq, ida_client=ida)
        worker.autonomous = True
        worker.max_turns = 25
        worker.on("status", lambda msg, _w=wid: _update_worker(worker_status, _w, "status", msg, signals))
        worker.on("commands", lambda cmds, _w=wid: _update_worker(worker_status, _w, "turn", worker.turn, signals))
        for evt in ["thinking", "results", "final_answer", "summary", "error"]:
            worker.on(evt, lambda *a: None)

        prompt = (
            f"SCHEMA RECOVERY: Analyze `{func_entry['name']}` at `{func_entry.get('ea', 0):#x}`. "
            "1. Use 'detect_serialization' to check for serialization patterns. "
            "2. If protobuf, use 'extract_proto_fields' then 'reconstruct_schema'. "
            "3. Document with 'write_document'. Set done=true when complete."
        )
        try:
            worker.chat(prompt)
            found[0] += 1
        except Exception:
            pass
        finally:
            scanned[0] += 1
            worker_status[wid] = {"target": "Idle", "status": "Waiting...", "turn": 0}
            signals.swarm_update.emit(dict(worker_status))
            worker_ids.put(wid)

    try:
        funcs = ida.execute("list_functions", {})
        if isinstance(funcs, dict) and "result" in funcs:
            funcs = funcs["result"]
        keywords = ["serial", "parse", "proto", "json", "encode", "decode", "pack", "unpack", "marshal", "schema"]
        candidates = [f for f in funcs if any(k in f.get("name", "").lower() for k in keywords)]
        if not candidates:
            candidates = [f for f in funcs if f.get("name", "").startswith("sub_")][:50]

        signals.swarm_progress.emit(0, len(candidates))

        while candidates or futures_map:
            while len(futures_map) < num_workers and candidates and not worker_ids.empty():
                t = candidates.pop(0)
                wid = worker_ids.get()
                fut = executor.submit(analyze_schema, t, wid)
                futures_map[fut] = t
            if futures_map:
                done, _ = concurrent.futures.wait(futures_map.keys(), timeout=1.0, return_when=concurrent.futures.FIRST_COMPLETED)
                for d in done:
                    futures_map.pop(d)
                    signals.swarm_progress.emit(scanned[0], scanned[0] + len(candidates) + len(futures_map))

        signals.status.emit(f"🎉 Schema recovery done! Scanned {scanned[0]}, found {found[0]}.")
    except Exception as e:
        signals.error.emit(f"Schema error: {e}")
    finally:
        signals.done.emit()


def _update_worker(status_dict, wid, key, value, signals):
    status_dict[wid][key] = value
    signals.swarm_update.emit(dict(status_dict))
