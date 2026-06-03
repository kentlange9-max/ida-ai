import * as vscode from 'vscode';

type IdaResult = {
  result?: unknown;
  error?: string;
};

let statusItem: vscode.StatusBarItem;

function serverUrl(): string {
  return vscode.workspace.getConfiguration('ida-ai').get<string>('serverUrl') || 'http://127.0.0.1:13370';
}

async function idaGet(path: string): Promise<any> {
  const response = await fetch(`${serverUrl()}${path}`);
  if (!response.ok) {
    throw new Error(`${response.status} ${response.statusText}`);
  }
  return response.json();
}

async function idaExec(tool: string, params: Record<string, unknown>): Promise<IdaResult> {
  const response = await fetch(`${serverUrl()}/exec`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ tool, params })
  });
  if (!response.ok) {
    throw new Error(`${response.status} ${response.statusText}`);
  }
  return response.json();
}

function wordAtCursor(): string | undefined {
  const editor = vscode.window.activeTextEditor;
  if (!editor) {
    return undefined;
  }
  const range = editor.document.getWordRangeAtPosition(editor.selection.active, /[A-Za-z_][A-Za-z0-9_]*|0x[0-9A-Fa-f]+/);
  return range ? editor.document.getText(range) : undefined;
}

async function refreshStatus(): Promise<void> {
  try {
    const info = await idaGet('/info');
    statusItem.text = `IDA-AI: ${info.file || info.name || 'connected'}`;
    statusItem.tooltip = JSON.stringify(info, null, 2);
    statusItem.backgroundColor = undefined;
  } catch (err) {
    statusItem.text = 'IDA-AI: offline';
    statusItem.tooltip = String(err);
    statusItem.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
  }
  statusItem.show();
}

async function queryFunctionAtCursor(): Promise<void> {
  const symbol = wordAtCursor();
  if (!symbol) {
    vscode.window.showWarningMessage('No symbol or address at cursor.');
    return;
  }
  const result = await idaExec('func_info', { ea: symbol });
  vscode.window.showInformationMessage(JSON.stringify(result.result || result, null, 2));
}

async function renameFunctionAtCursor(): Promise<void> {
  const symbol = wordAtCursor();
  if (!symbol) {
    vscode.window.showWarningMessage('No function/address at cursor.');
    return;
  }
  const name = await vscode.window.showInputBox({ prompt: 'New function name' });
  if (!name) {
    return;
  }
  const result = await idaExec('rename_function', { ea: symbol, name });
  vscode.window.showInformationMessage(String(result.result || result.error || 'Done'));
}

async function openKnowledgeGraph(context: vscode.ExtensionContext): Promise<void> {
  const panel = vscode.window.createWebviewPanel(
    'idaAiKnowledgeGraph',
    'IDA-AI Knowledge Graph',
    vscode.ViewColumn.Beside,
    { enableScripts: true }
  );
  let nodes: any[] = [];
  try {
    const functions = await idaExec('list_functions', { limit: 200 });
    const list = Array.isArray(functions.result) ? functions.result : [];
    nodes = list.map((fn: any) => ({ id: String(fn.ea || fn.address || fn.name), label: fn.name || String(fn.ea), size: fn.size || 1 }));
  } catch (_err) {
    nodes = [];
  }
  panel.webview.html = graphHtml(nodes, context.extensionUri, panel.webview);
}

async function openDiffView(): Promise<void> {
  const files = await vscode.window.showOpenDialog({
    canSelectMany: true,
    openLabel: 'Select two exported hash JSON files',
    filters: { JSON: ['json'] }
  });
  if (!files || files.length < 2) {
    vscode.window.showWarningMessage('Select two JSON files to diff.');
    return;
  }
  const left = JSON.parse(Buffer.from(await vscode.workspace.fs.readFile(files[0])).toString('utf8'));
  const right = JSON.parse(Buffer.from(await vscode.workspace.fs.readFile(files[1])).toString('utf8'));
  const diff = diffHashes(left, right);
  const panel = vscode.window.createWebviewPanel('idaAiDiff', 'IDA-AI Binary Diff', vscode.ViewColumn.Beside, { enableScripts: true });
  panel.webview.html = diffHtml(diff);
}

function normalizeHashExport(value: any): Map<string, any> {
  const rows = Array.isArray(value) ? value : (Array.isArray(value.functions) ? value.functions : []);
  const out = new Map<string, any>();
  for (const row of rows) {
    const key = String(row.ea || row.address || row.name);
    out.set(key, row);
  }
  return out;
}

function diffHashes(leftRaw: any, rightRaw: any): any {
  const left = normalizeHashExport(leftRaw);
  const right = normalizeHashExport(rightRaw);
  const added: any[] = [];
  const removed: any[] = [];
  const changed: any[] = [];
  for (const [key, row] of right.entries()) {
    if (!left.has(key)) {
      added.push(row);
      continue;
    }
    const old = left.get(key);
    if ((old.hash || old.sha256) !== (row.hash || row.sha256)) {
      changed.push({ before: old, after: row });
    }
  }
  for (const [key, row] of left.entries()) {
    if (!right.has(key)) {
      removed.push(row);
    }
  }
  return { added, removed, changed };
}

function graphHtml(nodes: any[], extensionUri: vscode.Uri, webview: vscode.Webview): string {
  const nonce = String(Date.now());
  const data = JSON.stringify(nodes).replace(/</g, '\\u003c');
  return `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline';">
  <style>
    body { margin: 0; font: 13px var(--vscode-font-family); color: var(--vscode-foreground); background: var(--vscode-editor-background); }
    #toolbar { padding: 8px 10px; border-bottom: 1px solid var(--vscode-panel-border); }
    #graph { position: fixed; inset: 38px 0 0 0; overflow: auto; padding: 12px; display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 8px; }
    .node { border: 1px solid var(--vscode-panel-border); border-radius: 6px; padding: 8px; background: var(--vscode-sideBar-background); }
    .label { font-weight: 600; word-break: break-word; }
    .meta { color: var(--vscode-descriptionForeground); margin-top: 4px; }
  </style>
</head>
<body>
  <div id="toolbar">Functions indexed: <span id="count"></span></div>
  <div id="graph"></div>
  <script nonce="${nonce}">
    const nodes = ${data};
    document.getElementById('count').textContent = nodes.length;
    const graph = document.getElementById('graph');
    for (const node of nodes) {
      const el = document.createElement('div');
      el.className = 'node';
      el.innerHTML = '<div class="label"></div><div class="meta"></div>';
      el.querySelector('.label').textContent = node.label;
      el.querySelector('.meta').textContent = node.id + ' | size ' + node.size;
      graph.appendChild(el);
    }
  </script>
</body>
</html>`;
}

function diffHtml(diff: any): string {
  const data = JSON.stringify(diff).replace(/</g, '\\u003c');
  return `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <style>
    body { font: 13px var(--vscode-font-family); color: var(--vscode-foreground); background: var(--vscode-editor-background); }
    h2 { margin-top: 18px; }
    table { width: 100%; border-collapse: collapse; }
    td, th { border-bottom: 1px solid var(--vscode-panel-border); padding: 6px; text-align: left; }
  </style>
</head>
<body>
  <h1>Binary Diff</h1>
  <div id="root"></div>
  <script>
    const diff = ${data};
    const root = document.getElementById('root');
    for (const section of ['added', 'removed', 'changed']) {
      const h = document.createElement('h2');
      h.textContent = section + ' (' + diff[section].length + ')';
      root.appendChild(h);
      const table = document.createElement('table');
      table.innerHTML = '<tr><th>Name</th><th>Address</th><th>Hash</th></tr>';
      for (const row of diff[section]) {
        const item = section === 'changed' ? row.after : row;
        const tr = document.createElement('tr');
        tr.innerHTML = '<td></td><td></td><td></td>';
        tr.children[0].textContent = item.name || '';
        tr.children[1].textContent = item.ea || item.address || '';
        tr.children[2].textContent = item.hash || item.sha256 || '';
        table.appendChild(tr);
      }
      root.appendChild(table);
    }
  </script>
</body>
</html>`;
}

export function activate(context: vscode.ExtensionContext): void {
  statusItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusItem.command = 'ida-ai.refreshStatus';
  context.subscriptions.push(statusItem);

  context.subscriptions.push(vscode.commands.registerCommand('ida-ai.refreshStatus', refreshStatus));
  context.subscriptions.push(vscode.commands.registerCommand('ida-ai.queryFunction', queryFunctionAtCursor));
  context.subscriptions.push(vscode.commands.registerCommand('ida-ai.renameFunction', renameFunctionAtCursor));
  context.subscriptions.push(vscode.commands.registerCommand('ida-ai.openKnowledgeGraph', () => openKnowledgeGraph(context)));
  context.subscriptions.push(vscode.commands.registerCommand('ida-ai.openDiffView', openDiffView));

  context.subscriptions.push(vscode.languages.registerHoverProvider(['cpp', 'c', 'python'], {
    async provideHover(document, position) {
      const range = document.getWordRangeAtPosition(position, /[A-Za-z_][A-Za-z0-9_]*|0x[0-9A-Fa-f]+/);
      if (!range) {
        return undefined;
      }
      const symbol = document.getText(range);
      try {
        const result = await idaExec('func_info', { ea: symbol });
        const info = result.result as any;
        if (!info || info.error) {
          return undefined;
        }
        return new vscode.Hover(new vscode.MarkdownString(`**${info.name || symbol}**\n\nAddress: \`${info.ea || symbol}\`\n\nSize: \`${info.size || '?'}\``));
      } catch (_err) {
        return undefined;
      }
    }
  }));

  context.subscriptions.push(vscode.languages.registerCompletionItemProvider(['cpp', 'c', 'python'], {
    async provideCompletionItems() {
      try {
        const result = await idaExec('list_functions', { limit: 200 });
        const list = Array.isArray(result.result) ? result.result : [];
        return list.map((fn: any) => new vscode.CompletionItem(fn.name || String(fn.ea), vscode.CompletionItemKind.Function));
      } catch (_err) {
        return [];
      }
    }
  }));

  context.subscriptions.push(vscode.languages.registerDefinitionProvider(['cpp', 'c', 'python'], {
    async provideDefinition(document, position) {
      const range = document.getWordRangeAtPosition(position, /[A-Za-z_][A-Za-z0-9_]*|0x[0-9A-Fa-f]+/);
      if (!range) {
        return undefined;
      }
      const symbol = document.getText(range);
      try {
        const result = await idaExec('func_info', { ea: symbol });
        const info = result.result as any;
        const name = info?.name || symbol;
        const files = await vscode.workspace.findFiles(`**/${name}.{c,cpp,cc,h,hpp,py,txt}`, '**/node_modules/**', 5);
        if (files.length > 0) {
          return new vscode.Location(files[0], new vscode.Position(0, 0));
        }
      } catch (_err) {
        return undefined;
      }
      return undefined;
    }
  }));

  refreshStatus();
}

export function deactivate(): void {}
