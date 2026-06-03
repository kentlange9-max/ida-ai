"""Local FastAPI Web Dashboard for IDA-AI."""

import os, json, glob, re, uuid, time, threading, queue
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, StreamingResponse

app = FastAPI()

# ═══ ASK-MODE THOUGHT GRAPH ═══
_ASK_SESSIONS = {}  # session_id -> session dict

def _run_ask_agent(session_id, query):
    """Run an agent in a background thread, emitting graph events."""
    sess = _ASK_SESSIONS[session_id]
    eq = sess["events"]
    node_id = [0]
    
    def _nid():
        node_id[0] += 1
        return f"n{node_id[0]}"
    
    def _add_node(ntype, label, title="", parent=None):
        nid = _nid()
        eq.put({"type": "node", "data": {"id": nid, "label": label[:60], "group": ntype, "title": title}})
        if parent:
            eq.put({"type": "edge", "data": {"from": parent, "to": nid}})
        return nid
    
    try:
        from .config import load_config
        from .groq_client import GroqClient
        from .ida_client import IDAClient
        from .agent import Agent
        
        cfg = load_config()
        groq = GroqClient(
            keys=cfg["groq_api_keys"], model=cfg["model"], url=cfg["groq_url"],
            max_tokens=cfg["max_tokens"], temperature=cfg["temperature"],
            samba_keys=cfg.get("samba_api_keys", []), samba_models=cfg.get("samba_models", []),
            samba_url=cfg.get("samba_url", "https://api.sambanova.ai/v1/chat/completions"),
            wisgate_keys=cfg.get("wisgate_api_keys", []),
            wisgate_url=cfg.get("wisgate_url", "https://api.wisgate.ai/v1/chat/completions"),
            openrouter_keys=cfg.get("openrouter_api_keys", []),
            openrouter_url=cfg.get("openrouter_url", "https://openrouter.ai/api/v1/chat/completions"),
            openrouter_model=cfg.get("openrouter_model", "tencent/hy3-preview:free"),
            ollama_url=cfg.get("ollama_url"), ollama_model=cfg.get("ollama_model"),
            provider_order=cfg.get("provider_order", ["groq", "wisgate", "openrouter", "samba"]),
        )
        ida = IDAClient(host=cfg["ida_server_host"], port=cfg["ida_server_port"])
        agent = Agent(groq, ida, max_turns=cfg["max_auto_turns"])
        agent.autonomous = True
        
        # Root node
        root = _add_node("query", query[:50], query)
        last_thought = [root]
        
        def on_thinking(thoughts):
            nid = _add_node("thought", thoughts[:55] + "..." if len(thoughts) > 55 else thoughts, thoughts, last_thought[0])
            last_thought[0] = nid
        
        def on_commands(cmds):
            for c in cmds:
                tool = c.get("tool", "?")
                params_s = json.dumps(c.get("params", {}), default=str)[:80]
                _add_node("tool_call", f"{tool}", f"{tool}({params_s})", last_thought[0])
        
        def on_results(results):
            for r in results:
                tool = r.get("tool", "?")
                res = r.get("result", "")
                res_str = json.dumps(res, default=str) if not isinstance(res, str) else res
                is_err = isinstance(res, str) and res.startswith("ERROR:")
                grp = "result_err" if is_err else "result_ok"
                lbl = f"✗ {tool}" if is_err else f"✓ {tool}"
                _add_node(grp, lbl, res_str[:300], last_thought[0])
        
        def on_summary(summary):
            _add_node("summary", "Summary", summary, last_thought[0])
        
        def on_final(raw):
            try:
                obj = json.loads(raw)
                s = obj.get("summary", raw[:200])
            except Exception:
                s = raw[:200]
            _add_node("final", "🏁 Done", s, last_thought[0])
        
        agent.on("thinking", on_thinking)
        agent.on("commands", on_commands)
        agent.on("results", on_results)
        agent.on("summary", on_summary)
        agent.on("final_answer", on_final)
        agent.on("status", lambda m: None)
        agent.on("error", lambda m: _add_node("result_err", f"⚠ {m[:40]}", m, last_thought[0]))
        
        agent.chat(query)
        sess["status"] = "done"
    except Exception as e:
        _add_node("result_err", f"Fatal: {str(e)[:40]}", str(e), "n1")
        sess["status"] = "error"
    finally:
        eq.put(None)  # sentinel

@app.post("/api/ask")
async def api_ask(body: dict):
    query = body.get("query", "")
    if not query:
        return {"error": "No query provided"}
    sid = str(uuid.uuid4())[:8]
    sess = {"status": "running", "query": query, "events": queue.Queue(), "nodes": [], "edges": []}
    _ASK_SESSIONS[sid] = sess
    t = threading.Thread(target=_run_ask_agent, args=(sid, query), daemon=True)
    t.start()
    sess["thread"] = t
    return {"session_id": sid}

@app.get("/api/ask/stream/{session_id}")
async def api_ask_stream(session_id: str):
    sess = _ASK_SESSIONS.get(session_id)
    if not sess:
        return {"error": "Session not found"}
    
    def event_gen():
        eq = sess["events"]
        while True:
            try:
                evt = eq.get(timeout=60)
            except Exception:
                yield f"data: {json.dumps({'type':'ping'})}\n\n"
                continue
            if evt is None:
                yield f"data: {json.dumps({'type':'done','status':sess['status']})}\n\n"
                break
            if evt["type"] == "node":
                sess["nodes"].append(evt["data"])
            elif evt["type"] == "edge":
                sess["edges"].append(evt["data"])
            yield f"data: {json.dumps(evt)}\n\n"
    
    return StreamingResponse(event_gen(), media_type="text/event-stream")

def get_log_dir():
    try:
        from .config import load_config
        cfg = load_config()
        from .ida_client import IDAClient
        client = IDAClient(host=cfg["ida_server_host"], port=cfg["ida_server_port"])
        return client.get_log_dir()
    except Exception:
        return ""

@app.get("/api/data")
def api_data():
    ld = get_log_dir()
    if not ld:
        return {"error": "Cannot connect to IDA Server. Is it running?"}
    parent_dir = os.path.dirname(ld)

    # 1. Knowledge
    db_path = os.path.join(parent_dir, "knowledge.json")
    knowledge = {}
    if os.path.exists(db_path):
        try:
            with open(db_path, "r") as f: knowledge = json.load(f)
        except: pass

    # 2. Docs
    docs_dir = os.path.join(parent_dir, "docs")
    docs = []
    if os.path.exists(docs_dir):
        for f in glob.glob(os.path.join(docs_dir, "*.md")):
            try:
                with open(f, "r", encoding="utf-8") as file:
                    docs.append({"name": os.path.basename(f).replace(".md",""), "content": file.read()})
            except: pass

    # 3. Actions
    actions = []
    if os.path.exists(ld):
        for f in glob.glob(os.path.join(ld, "*.txt")):
            m = re.search(r'(\d{8}_\d{6})_\d+_(.+?)_(0x[0-9a-fA-F]+)\.txt', os.path.basename(f))
            if m:
                try:
                    with open(f, "r", encoding="utf-8") as file:
                        actions.append({"timestamp": m.group(1), "action": m.group(2), "address": m.group(3), "details": file.read()})
                except: pass

    # Build graph
    nodes = [
        {"id":"REAPER","label":"REAPER AI","group":"core","size":40},
        {"id":"KNOWLEDGE","label":"Knowledge","group":"category","size":30},
        {"id":"DOCS","label":"Documentation","group":"category","size":30},
        {"id":"ACTIONS","label":"Modifications","group":"category","size":30}
    ]
    edges = [{"from":"REAPER","to":"KNOWLEDGE"},{"from":"REAPER","to":"DOCS"},{"from":"REAPER","to":"ACTIONS"}]
    node_id_map = {}

    for topic, entries in knowledge.items():
        t_id = f"K_{topic}"
        nodes.append({"id":t_id,"label":topic,"group":"topic"})
        edges.append({"from":"KNOWLEDGE","to":t_id})
        for i, entry in enumerate(entries):
            e_id = f"K_{topic}_{i}"
            nodes.append({"id":e_id,"label":entry[:22]+"..." if len(entry)>22 else entry,"group":"fact","title":entry})
            edges.append({"from":t_id,"to":e_id})

    for doc in docs:
        d_id = f"D_{doc['name']}"
        nodes.append({"id":d_id,"label":doc['name'],"group":"document","title":"Click to view"})
        edges.append({"from":"DOCS","to":d_id})
        node_id_map[doc['name']] = d_id

    ag = {}
    for act in actions:
        ag.setdefault(act['action'],[]).append(act)

    for atype, items in ag.items():
        cs = 40
        for ci in range(0, len(items), cs):
            chunk = items[ci:ci+cs]
            at_id = f"A_{atype}_{ci}"
            label = atype if ci==0 else f"{atype} ({ci//cs+1})"
            extra = ci > 0
            ts = chunk[-1].get("timestamp") if chunk else None
            nodes.append({"id":at_id,"label":label,"group":"action_type","is_expanded_only":extra, "ts":ts})
            edges.append({"from":"ACTIONS","to":at_id,"is_expanded_only":extra, "ts":ts})
            for idx, item in enumerate(chunk):
                gi = ci+idx
                a_id = f"A_{atype}_{item['address']}_{gi}"
                hide = extra or idx >= 3
                its = item.get("timestamp")
                nodes.append({"id":a_id,"label":item['address'],"group":"action","title":item['details'],"is_expanded_only":hide, "ts":its})
                edges.append({"from":at_id,"to":a_id,"is_expanded_only":hide, "ts":its})
                if item['address'] not in node_id_map: node_id_map[item['address']] = a_id
            if ci==0 and len(items)>3:
                mid = f"{at_id}_more"
                nodes.append({"id":mid,"label":f"+ {len(items)-3} more","group":"action","is_collapsed_only":True})
                edges.append({"from":at_id,"to":mid,"is_collapsed_only":True})

    # XREFs
    try:
        from .config import load_config
        cfg = load_config()
        from .ida_client import IDAClient
        client = IDAClient(host=cfg["ida_server_host"], port=cfg["ida_server_port"])
        targets = list(node_id_map.keys())
        if targets:
            resp = client.execute("get_func_xrefs_batch", {"eas": targets})
            xrefs = resp.get("result", {}) if isinstance(resp, dict) else resp
            for src, tl in xrefs.items():
                if src in node_id_map:
                    fid = node_id_map[src]
                    for t in tl:
                        tid = node_id_map.get(t.get("name")) or node_id_map.get(hex(t.get("ea",0)))
                        if tid and fid != tid:
                            edges.append({"from":fid,"to":tid,"arrows":"to","color":{"color":"#e85d9b","opacity":0.5},"width":1.5,"dashes":True})
    except: pass

    return {"knowledge":knowledge,"docs":docs,"actions":actions,"graph":{"nodes":nodes,"edges":edges},"idb_dir":parent_dir}

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>REAPER Intelligence 3D</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&family=Fira+Code:wght@400;500&display=swap" rel="stylesheet">
<script src="https://unpkg.com/3d-force-graph"></script>
<script src="https://unpkg.com/three"></script>
<script src="https://unpkg.com/three-spritetext"></script>
<script src="https://cdn.jsdelivr.net/npm/marked/marked.min.js"></script>
<style>
:root {
  --bg: #030305;
  --frost: rgba(10, 10, 15, 0.6);
  --glass: rgba(255, 255, 255, 0.03);
  --gb: rgba(255, 255, 255, 0.05);
  --accent: #ff2a5f;
  --accent-glow: rgba(255, 42, 95, 0.4);
  --ok: #00ff88;
  --t: #f0f0f5;
  --td: #8a8a9e;
  --tf: #4a4a5e;
  --r: 12px;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { background: var(--bg); color: var(--t); font-family: 'Inter', sans-serif; height: 100vh; overflow: hidden; display: flex; flex-direction: column; }

/* Background space nebula effects */
body::before, body::after { content: ''; position: fixed; border-radius: 50%; filter: blur(140px); z-index: 0; pointer-events: none; }
body::before { width: 600px; height: 600px; background: radial-gradient(circle, var(--accent-glow) 0%, transparent 60%); top: -200px; left: -100px; }
body::after { width: 500px; height: 500px; background: radial-gradient(circle, rgba(0,255,136,0.15) 0%, transparent 60%); bottom: -150px; right: -50px; }

header { position: relative; z-index: 100; padding: 1rem 2rem; display: flex; justify-content: space-between; align-items: center; background: var(--frost); backdrop-filter: blur(20px); border-bottom: 1px solid var(--gb); }
.logo { display: flex; align-items: center; gap: 1rem; }
.logo h1 { font-size: 1.4rem; font-weight: 900; letter-spacing: 1px; background: linear-gradient(135deg, #ff2a5f, #ff7a00); -webkit-background-clip: text; -webkit-text-fill-color: transparent; text-transform: uppercase; }

.pill { display: flex; align-items: center; gap: 6px; padding: 4px 14px; border-radius: 99px; font-size: 0.7rem; font-weight: 700; letter-spacing: 1px; text-transform: uppercase; }
.pill.on { background: rgba(0,255,136,0.1); color: var(--ok); border: 1px solid rgba(0,255,136,0.2); box-shadow: 0 0 10px rgba(0,255,136,0.2); }
.pill.off { background: rgba(255,42,95,0.1); color: var(--accent); border: 1px solid rgba(255,42,95,0.2); }
.dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; box-shadow: 0 0 5px currentColor; }

.nav { display: flex; gap: 8px; }
.nb { background: var(--glass); color: var(--td); border: 1px solid transparent; padding: 8px 18px; border-radius: 8px; cursor: pointer; font-family: inherit; font-weight: 600; font-size: 0.85rem; transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1); }
.nb:hover { color: var(--t); border-color: var(--gb); background: rgba(255,255,255,0.06); }
.nb.act { color: #fff; background: var(--accent); border-color: #ff5e87; box-shadow: 0 0 20px var(--accent-glow); }

main { flex: 1; position: relative; z-index: 1; }
.vw { position: absolute; inset: 0; opacity: 0; pointer-events: none; transition: opacity 0.5s ease; padding: 2rem; overflow-y: auto; }
.vw.act { opacity: 1; pointer-events: all; }

/* 3D Graph Container */
#graph-container { position: absolute; inset: 0; margin: -2rem; }

/* Floating Info Panel */
.panel { background: rgba(15,15,20,0.8); backdrop-filter: blur(25px); border: 1px solid rgba(255,255,255,0.1); border-radius: var(--r); padding: 1.5rem; box-shadow: 0 20px 40px rgba(0,0,0,0.5), inset 0 1px 0 rgba(255,255,255,0.05); }

#node-info { position: absolute; top: 20px; left: 20px; width: 350px; z-index: 10; display: none; opacity: 0; transition: opacity 0.3s, transform 0.3s; transform: translateY(10px); }
#node-info.show { display: block; opacity: 1; transform: translateY(0); }
#ni-title { font-size: 1.1rem; font-weight: 700; color: #fff; margin-bottom: 0.5rem; word-break: break-all; }
#ni-type { font-size: 0.7rem; text-transform: uppercase; letter-spacing: 1px; color: var(--accent); margin-bottom: 1rem; font-weight: 800; }
#ni-desc { font-size: 0.85rem; line-height: 1.5; color: var(--td); max-height: 400px; overflow-y: auto; font-family: 'Fira Code', monospace; }

/* HUD Controls */
#hud { position: absolute; bottom: 20px; right: 20px; z-index: 10; display: flex; gap: 10px; }
.hud-btn { background: var(--frost); border: 1px solid var(--gb); color: var(--td); width: 40px; height: 40px; border-radius: 50%; display: flex; align-items: center; justify-content: center; cursor: pointer; transition: 0.3s; font-size: 1.2rem; }
.hud-btn:hover { background: rgba(255,255,255,0.1); color: #fff; transform: scale(1.1); }

/* Document View */
.doc-grid { display: grid; grid-template-columns: 250px 1fr; gap: 2rem; height: 100%; }
.doc-list { display: flex; flex-direction: column; gap: 8px; border-right: 1px solid var(--gb); padding-right: 1rem; overflow-y: auto; }
.doc-item { padding: 12px; border-radius: 8px; cursor: pointer; transition: 0.2s; border: 1px solid transparent; color: var(--td); font-weight: 500; font-size: 0.9rem; }
.doc-item:hover { background: var(--glass); color: #fff; border-color: var(--gb); }
.doc-viewer { padding: 2rem; background: var(--frost); border-radius: var(--r); border: 1px solid var(--gb); overflow-y: auto; }
.doc-viewer h1, .doc-viewer h2 { color: #fff; border-bottom: 1px solid var(--gb); padding-bottom: 10px; margin-bottom: 20px; }
.doc-viewer p, .doc-viewer li { color: #d0d0d5; line-height: 1.7; margin-bottom: 1rem; }
.doc-viewer pre { background: #000; padding: 15px; border-radius: 8px; border: 1px solid #333; overflow-x: auto; font-family: 'Fira Code', monospace; font-size: 0.85rem; margin-bottom: 1rem; }
.doc-viewer code { font-family: 'Fira Code', monospace; color: var(--accent); background: rgba(255,42,95,0.1); padding: 2px 6px; border-radius: 4px; }

/* Ask Mode UI */
#ask-ui { max-width: 800px; margin: 0 auto; display: flex; flex-direction: column; height: 100%; gap: 1.5rem; }
.ask-input { display: flex; gap: 1rem; }
#ask-q { flex: 1; background: rgba(0,0,0,0.3); border: 1px solid var(--gb); padding: 15px 20px; border-radius: 12px; color: #fff; font-family: inherit; font-size: 1rem; transition: border-color 0.3s; outline: none; box-shadow: inset 0 2px 10px rgba(0,0,0,0.5); }
#ask-q:focus { border-color: var(--accent); box-shadow: inset 0 2px 10px rgba(0,0,0,0.5), 0 0 15px var(--accent-glow); }
#ask-go { background: linear-gradient(135deg, #ff2a5f, #ff7a00); border: none; padding: 0 30px; border-radius: 12px; color: #fff; font-weight: 800; cursor: pointer; text-transform: uppercase; letter-spacing: 1px; transition: transform 0.2s, box-shadow 0.2s; }
#ask-go:hover { transform: translateY(-2px); box-shadow: 0 10px 20px rgba(255,42,95,0.4); }
#ask-go:disabled { filter: grayscale(1); cursor: not-allowed; transform: none; }

#ask-stream { flex: 1; background: var(--frost); border: 1px solid var(--gb); border-radius: var(--r); padding: 20px; overflow-y: auto; font-family: 'Fira Code', monospace; font-size: 0.85rem; display: flex; flex-direction: column; gap: 10px; }
.stream-item { padding: 10px; border-radius: 6px; background: rgba(0,0,0,0.2); border-left: 3px solid var(--td); animation: slideIn 0.3s ease forwards; opacity: 0; transform: translateX(-10px); }
.stream-item.thought { border-color: #fbbf24; color: #fbbf24; }
.stream-item.tool { border-color: #22d3ee; color: #a5f3fc; }
.stream-item.res_ok { border-color: #4ade80; color: #86efac; }
.stream-item.res_err { border-color: #ef4444; color: #fca5a5; }
.stream-item.summary { border-color: #a855f7; color: #e9d5ff; font-weight: bold; background: rgba(168,85,247,0.1); }

@keyframes slideIn { to { opacity: 1; transform: translateX(0); } }

/* Scrollbars */
::-webkit-scrollbar { width: 8px; height: 8px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: rgba(255,255,255,0.1); border-radius: 10px; }
::-webkit-scrollbar-thumb:hover { background: rgba(255,255,255,0.2); }
</style>
</head>
<body>

<header>
  <div class="logo">
    <h1>REAPER</h1>
    <div id="st" class="pill off"><div class="dot"></div><span>Syncing...</span></div>
  </div>
  <div class="nav">
    <button class="nb act" onclick="sw('graph')">Neural Graph</button>
    <button class="nb" onclick="sw('ask')">Terminal</button>
    <button class="nb" onclick="sw('docs')">Library</button>
  </div>
</header>

<main>
  <!-- 3D Graph View -->
  <div id="view-graph" class="vw act">
    <div id="graph-container"></div>
    
    <div id="node-info" class="panel">
      <div id="ni-type"></div>
      <div id="ni-title"></div>
      <div id="ni-desc"></div>
    </div>
    
    <div id="hud">
      <button class="hud-btn" onclick="Graph.zoomToFit(1000)" title="Reset View">⛶</button>
      <button class="hud-btn" onclick="toggleRotation()" title="Toggle Rotation">↻</button>
    </div>
  </div>

  <!-- Terminal/Ask View -->
  <div id="view-ask" class="vw">
    <div id="ask-ui">
      <div class="ask-input">
        <input type="text" id="ask-q" placeholder="Command REAPER to analyze or exploit..." onkeypress="if(event.key==='Enter') askGo()">
        <button id="ask-go" onclick="askGo()">Execute</button>
      </div>
      <div id="ask-stream">
        <div style="color:var(--td);text-align:center;margin-top:20px;">Awaiting directive...</div>
      </div>
    </div>
  </div>

  <!-- Docs View -->
  <div id="view-docs" class="vw">
    <div class="doc-grid panel">
      <div class="doc-list" id="dl"></div>
      <div class="doc-viewer" id="dv">
        <div id="dt" style="font-size:1.5rem;font-weight:800;color:#fff;margin-bottom:1rem">Select a document</div>
        <div id="dc" style="color:var(--td)"></div>
      </div>
    </div>
  </div>
</main>

<script>
let D = {graph:{nodes:[],edges:[]}}, Graph, isRotating = true;

const COLORS = {
  core: '#ff2a5f',
  category: '#22d3ee',
  topic: '#a855f7',
  fact: '#fbbf24',
  document: '#4ade80',
  action_type: '#f97316',
  action: '#e85d9b'
};

function initGraph() {
  const elem = document.getElementById('graph-container');
  
  Graph = ForceGraph3D()(elem)
    .backgroundColor('#00000000') // transparent to show nebula
    .nodeAutoColorBy('group')
    .nodeColor(n => COLORS[n.group] || '#ffffff')
    .nodeLabel(n => `${n.group.toUpperCase()}: ${n.label}`)
    .nodeRelSize(6)
    .nodeResolution(32)
    .linkWidth(1)
    .linkColor(l => l.color ? l.color.color : 'rgba(255,255,255,0.1)')
    .linkDirectionalParticles(2)
    .linkDirectionalParticleSpeed(d => 0.005)
    .linkDirectionalParticleWidth(2)
    .onNodeClick(n => {
      // Focus camera on node
      const distance = 100;
      const distRatio = 1 + distance/Math.hypot(n.x, n.y, n.z);
      Graph.cameraPosition(
        { x: n.x * distRatio, y: n.y * distRatio, z: n.z * distRatio },
        n, 
        2000
      );
      
      // Show info panel
      const ni = document.getElementById('node-info');
      document.getElementById('ni-type').textContent = n.group;
      document.getElementById('ni-title').textContent = n.label;
      document.getElementById('ni-desc').textContent = n.title || 'No additional data.';
      ni.classList.add('show');
      
      // If document, open it
      if(n.group === 'document') {
        setTimeout(() => {
          sw('docs');
          let d = D.docs.find(x => x.name === n.label);
          if(d) sd(d);
        }, 500);
      }
    })
    .onBackgroundClick(() => {
      document.getElementById('node-info').classList.remove('show');
    });

  // Custom node rendering for text labels on core nodes
  Graph.nodeThreeObject(node => {
    if (node.group === 'core' || node.group === 'category') {
      const sprite = new SpriteText(node.label);
      sprite.color = '#fff';
      sprite.textHeight = node.group === 'core' ? 12 : 6;
      sprite.fontWeight = 'bold';
      return sprite;
    }
    return false;
  });

  // Orbital rotation
  let angle = 0;
  setInterval(() => {
    if(isRotating && Graph) {
      Graph.cameraPosition({
        x: 400 * Math.sin(angle),
        z: 400 * Math.cos(angle)
      });
      angle += Math.PI / 1000;
    }
  }, 30);
}

function toggleRotation() {
  isRotating = !isRotating;
}

async function fetchData() {
  try {
    let r = await fetch('/api/data');
    let d = await r.json();
    if(d.error) return;
    D = d;
    
    if(!Graph) initGraph();
    Graph.graphData(D.graph);
    
    // Update Docs list
    let dl = document.getElementById('dl'); 
    dl.innerHTML = '';
    D.docs.forEach(x => {
      let b = document.createElement('div');
      b.className = 'doc-item';
      b.textContent = x.name;
      b.onclick = () => sd(x);
      dl.appendChild(b);
    });
    
    document.getElementById('st').className = 'pill on';
    document.getElementById('st').innerHTML = '<div class="dot"></div><span>Live</span>';
  } catch(e) {
    document.getElementById('st').className = 'pill off';
    document.getElementById('st').innerHTML = '<div class="dot"></div><span>Offline</span>';
  }
}

function sw(id) {
  document.querySelectorAll('.nb').forEach(b => b.classList.remove('act'));
  document.querySelector(`.nb[onclick="sw('${id}')"]`).classList.add('act');
  document.querySelectorAll('.vw').forEach(v => v.classList.remove('act'));
  document.getElementById('view-'+id).classList.add('act');
  if(id === 'graph') {
    isRotating = true; // resume rotation when returning
  } else {
    isRotating = false;
  }
}

function sd(d) {
  document.getElementById('dt').innerHTML = d.name;
  document.getElementById('dc').innerHTML = marked ? marked.parse(d.content) : d.content;
}

// Initial fetch and polling
fetchData();
setInterval(fetchData, 5000);

// Terminal Ask Logic
async function askGo() {
  let q = document.getElementById('ask-q').value.trim();
  if(!q) return;
  
  const btn = document.getElementById('ask-go');
  const stream = document.getElementById('ask-stream');
  
  btn.disabled = true;
  stream.innerHTML = `<div class="stream-item" style="border-color:#fff;color:#fff">Directive: ${q}</div>`;
  
  try {
    let r = await fetch('/api/ask', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({query:q})
    });
    let d = await r.json();
    if(d.error) {
      stream.innerHTML += `<div class="stream-item res_err">Error: ${d.error}</div>`;
      btn.disabled = false;
      return;
    }
    
    let es = new EventSource('/api/ask/stream/' + d.session_id);
    es.onmessage = function(e) {
      let evt = JSON.parse(e.data);
      if(evt.type === 'node') {
        let n = evt.data;
        let cName = 'thought';
        if(n.group === 'tool_call') cName = 'tool';
        if(n.group === 'result_ok') cName = 'res_ok';
        if(n.group === 'result_err') cName = 'res_err';
        if(n.group === 'summary' || n.group === 'final') cName = 'summary';
        
        let html = `<div class="stream-item ${cName}"><strong>${n.label}</strong><br><span style="opacity:0.8">${n.title || ''}</span></div>`;
        stream.innerHTML += html;
        stream.scrollTop = stream.scrollHeight;
      } else if(evt.type === 'done') {
        btn.disabled = false;
        es.close();
      }
    };
    es.onerror = function() {
      btn.disabled = false;
      es.close();
    };
  } catch(e) {
    stream.innerHTML += `<div class="stream-item res_err">Network failure: ${e}</div>`;
    btn.disabled = false;
  }
}
</script></body></html>
"""

@app.get("/")
def read_root():
    return HTMLResponse(HTML_TEMPLATE)

def run_web(port=8000):
    import uvicorn
    print(f"Starting web dashboard on http://127.0.0.1:{port}")
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
