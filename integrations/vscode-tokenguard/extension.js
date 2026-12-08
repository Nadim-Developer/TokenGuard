// Minimal dependency-free VS Code extension prototype for TokenGuard local control plane.
const vscode = require("vscode");

async function checkStatus() {
  const baseUrl = vscode.workspace.getConfiguration("tokenguard").get("baseUrl", "http://127.0.0.1:8080");
  try {
    const resp = await fetch(`${baseUrl}/health/ready`);
    const body = await resp.json();
    vscode.window.showInformationMessage(`TokenGuard: ${body.status} (db=${body.database})`);
  } catch (err) {
    vscode.window.showErrorMessage(`TokenGuard offline at ${baseUrl}: ${err.message}`);
  }
}

function openDashboard() {
  const baseUrl = vscode.workspace.getConfiguration("tokenguard").get("baseUrl", "http://127.0.0.1:8080");
  vscode.env.openExternal(vscode.Uri.parse(`${baseUrl}/dashboard/`));
}

function activate(context) {
  context.subscriptions.push(
    vscode.commands.registerCommand("tokenguard.checkStatus", checkStatus),
    vscode.commands.registerCommand("tokenguard.openDashboard", openDashboard)
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
