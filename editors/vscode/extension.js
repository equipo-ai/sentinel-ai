'use strict';

const vscode = require('vscode');
const path = require('node:path');
const os = require('node:os');
const cli = require('./lib/sentinel_cli');

let outputChannel;
let statusBarItem;

function getConfig() {
  const cfg = vscode.workspace.getConfiguration('sentinel');
  const workspaceDir = vscode.workspace.workspaceFolders?.[0]?.uri?.fsPath || '';
  const rootDir = cli.resolveSentinelRoot(cfg.get('rootPath', ''), workspaceDir || path.resolve(__dirname, '../..'));
  const garden = cfg.get('gardenPath', '').trim() || workspaceDir || path.join(os.homedir(), 'Projects');
  return {
    rootDir,
    targetOS: cfg.get('targetOS', 'auto'),
    allowedTargets: cfg.get('allowedTargets', '203.0.113.0/24'),
    garden,
    ollamaModel: cfg.get('ollamaModel', 'llama3.2')
  };
}

function renderAuditHtml(entries) {
  const rows = (entries || [])
    .map((e) => {
      const d = e?.decision || {};
      const intent = e?.request?.intent || {};
      const badgeClass = d.allowed ? 'allow' : 'deny';
      const label = d.allowed ? 'ALLOW' : 'DENY';
      const cmd = [intent.command || '', ...(intent.args || [])].join(' ').trim();
      return `<tr>
        <td><span class="badge ${badgeClass}">${label}</span></td>
        <td class="mono">${cli.escapeHtml(d.runtime || d.target_os || '-')}</td>
        <td class="mono">${cli.escapeHtml(cmd)}</td>
        <td class="mono rule">${cli.escapeHtml(d.rule_id || '-')}</td>
        <td class="mono muted">${cli.escapeHtml((e.timestamp || '').slice(11, 19))}</td>
      </tr>`;
    })
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
  <style>
    body { background: #090d14; color: #e2e8f0; font-family: -apple-system, BlinkMacSystemFont, sans-serif; padding: 16px; margin: 0; }
    h1 { font-size: 16px; margin: 0 0 12px; color: #22d3ee; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 8px; border-bottom: 1px solid #1e293b; }
    th { color: #94a3b8; font-size: 11px; letter-spacing: 0.04em; text-transform: uppercase; }
    .mono { font-family: ui-monospace, Menlo, monospace; }
    .muted { color: #94a3b8; }
    .rule { color: #22d3ee; }
    .badge { padding: 2px 8px; border-radius: 999px; font-weight: 700; font-size: 10px; }
    .allow { background: rgba(16,185,129,0.16); color: #10b981; border: 1px solid rgba(16,185,129,0.4); }
    .deny { background: rgba(244,63,94,0.16); color: #f43f5e; border: 1px solid rgba(244,63,94,0.4); }
  </style>
</head>
<body>
  <h1>Sentinel-IA — Conclave Audit Logs (${cli.escapeHtml((entries || []).length)})</h1>
  <table>
    <thead><tr><th>Verdict</th><th>Runtime</th><th>Command</th><th>Rule ID</th><th>Time</th></tr></thead>
    <tbody>${rows || '<tr><td colspan="5" class="muted">No audit entries yet.</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

function logDecision(title, obj) {
  outputChannel.appendLine(`\n=== ${title} ===`);
  outputChannel.appendLine(JSON.stringify(obj, null, 2));
  outputChannel.show(true);
}

async function handleEval(commandText) {
  try {
    const cfg = getConfig();
    const decision = await cli.runEval(cfg.rootDir, commandText, {
      targetOS: cfg.targetOS,
      garden: cfg.garden,
      targets: cfg.allowedTargets
    });
    logDecision(`Conclave Audit: ${commandText}`, decision);
    const verdict = decision.allowed ? 'ALLOW' : 'DENY';
    const msg = `Sentinel-IA [${verdict}] ${decision.rule_id} (${decision.runtime || decision.target_os})`;
    if (decision.allowed) {
      vscode.window.showInformationMessage(msg);
    } else {
      vscode.window.showWarningMessage(msg);
    }
  } catch (err) {
    vscode.window.showErrorMessage(`Sentinel-IA: ${err.message}`);
  }
}

function activate(context) {
  outputChannel = vscode.window.createOutputChannel('Sentinel-IA');
  statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBarItem.text = '$(shield) Sentinel-IA';
  statusBarItem.tooltip = 'Sentinel-IA: Audit command via The Conclave';
  statusBarItem.command = 'sentinel.evalCommand';
  statusBarItem.show();

  context.subscriptions.push(
    outputChannel,
    statusBarItem,
    vscode.commands.registerCommand('sentinel.evalCommand', async () => {
      const cmd = await vscode.window.showInputBox({
        prompt: 'Command to audit via The Conclave + Rust Policy Engine (never executed in shell)',
        placeHolder: 'nmap -sV 203.0.113.10'
      });
      if (cmd && cmd.trim()) {
        await handleEval(cmd.trim());
      }
    }),
    vscode.commands.registerCommand('sentinel.evalSelection', async () => {
      const editor = vscode.window.activeTextEditor;
      const selected = editor ? editor.document.getText(editor.selection).trim() : '';
      if (!selected) {
        vscode.window.showWarningMessage('Sentinel-IA: Select a command first.');
        return;
      }
      await handleEval(selected);
    }),
    vscode.commands.registerCommand('sentinel.askOllama', async () => {
      const prompt = await vscode.window.showInputBox({
        prompt: 'Prompt for local Ollama AI Planner (proposal will be audited by The Conclave)',
        placeHolder: 'scan 203.0.113.10 for open services'
      });
      if (!prompt || !prompt.trim()) return;
      try {
        const cfg = getConfig();
        const res = await cli.runAsk(cfg.rootDir, prompt.trim(), {
          model: cfg.ollamaModel,
          garden: cfg.garden,
          targets: cfg.allowedTargets
        });
        logDecision('Ollama Proposal + Conclave Verdict', res);
      } catch (err) {
        vscode.window.showErrorMessage(`Sentinel-IA: ${err.message}`);
      }
    }),
    vscode.commands.registerCommand('sentinel.searchMemory', async () => {
      const query = await vscode.window.showInputBox({
        prompt: 'Semantic query for SQLite Vector Memory',
        placeHolder: 'puerto 80 203.0.113.10'
      });
      if (!query || !query.trim()) return;
      try {
        const cfg = getConfig();
        const hits = await cli.searchMemories(cfg.rootDir, query.trim(), 8);
        logDecision(`Vector Memory Search: ${query}`, hits);
      } catch (err) {
        vscode.window.showErrorMessage(`Sentinel-IA: ${err.message}`);
      }
    }),
    vscode.commands.registerCommand('sentinel.addMemory', async () => {
      const text = await vscode.window.showInputBox({
        prompt: 'Note to persist in SQLite Vector Memory',
        placeHolder: 'Scanned 203.0.113.10 port 80 nginx'
      });
      if (!text || !text.trim()) return;
      try {
        const cfg = getConfig();
        const rec = await cli.addMemory(cfg.rootDir, text.trim());
        vscode.window.showInformationMessage(`Sentinel-IA: Saved memory ${rec.id}`);
      } catch (err) {
        vscode.window.showErrorMessage(`Sentinel-IA: ${err.message}`);
      }
    }),
    vscode.commands.registerCommand('sentinel.showAuditLogs', async () => {
      try {
        const cfg = getConfig();
        const entries = await cli.getAuditLogs(cfg.rootDir, 200);
        const panel = vscode.window.createWebviewPanel(
          'sentinelAuditLogs',
          'Sentinel-IA Audit Logs',
          vscode.ViewColumn.One,
          { enableScripts: false }
        );
        panel.webview.html = renderAuditHtml(entries);
      } catch (err) {
        vscode.window.showErrorMessage(`Sentinel-IA: ${err.message}`);
      }
    }),
    vscode.commands.registerCommand('sentinel.doctor', async () => {
      try {
        const cfg = getConfig();
        const report = await cli.getDoctorStatus(cfg.rootDir);
        logDecision('Sentinel-IA Doctor', report);
      } catch (err) {
        vscode.window.showErrorMessage(`Sentinel-IA: ${err.message}`);
      }
    })
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
