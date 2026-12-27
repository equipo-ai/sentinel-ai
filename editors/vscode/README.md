# Sentinel-IA — Extensión para VS Code

Extensión **sin dependencias externas en runtime** que conecta VS Code directamente con `bin/sentinel` usando `child_process.execFile` (nunca `sh -c`).

## Comandos Incluidos
- `Sentinel-IA: Audit Command (Conclave)` — evalúa un comando contra el Policy Engine en Rust.
- `Sentinel-IA: Audit Selected Command` — audita el texto seleccionado (también en menú contextual).
- `Sentinel-IA: Ask Ollama & Audit Proposal` — pide una propuesta a Ollama local y la audita por **The Conclave**.
- `Sentinel-IA: Search Vector Memory` — busca en `.sentinel/memory.db`.
- `Sentinel-IA: Save Note to Vector Memory` — guarda hallazgos técnicos en memoria vectorial.
- `Sentinel-IA: Show Audit Logs Panel` — panel Webview oscuro con CSP estricta y HTML escapado.
- `Sentinel-IA: Run System Doctor` — diagnóstico JSON de todos los componentes.

## Uso Local (Extension Development Host)
1. Compila los binarios desde la raíz del repo:
   ```bash
   make build
   ```
2. Abre `editors/vscode/` en VS Code y pulsa **F5** (*Run Extension*).
3. Ejecuta las pruebas reales contra `bin/sentinel`:
   ```bash
   node --test editors/vscode/test/sentinel_cli.test.js
   ```

## Configuración (`settings.json`)
```json
{
  "sentinel.rootPath": "/ruta/a/sentinel-ai",
  "sentinel.allowedTargets": "203.0.113.0/24",
  "sentinel.gardenPath": "~/Projects",
  "sentinel.targetOS": "auto",
  "sentinel.ollamaModel": "llama3.2"
}
```
