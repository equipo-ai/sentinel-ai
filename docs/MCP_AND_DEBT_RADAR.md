# Servidor MCP Local & Integración Universal `debt-radar`

Sentinel-IA incluye un servidor **MCP (Model Context Protocol)** sobre `stdio` (JSON-RPC 2.0) y un conector **`debt-radar`** en Go stdlib puro: **cero dependencias externas, cero telemetría y ejecución 100% local**.

## 1. Integración `debt-radar` (3 modos, fail-closed)

```bash
sentinel debt-radar --path . --json --save-memory
```

1. **`local_cli`**: si existe `DEBT_RADAR_BIN` o un binario `debt-radar` en `PATH`, lo ejecuta directamente con `argv` (sin `sh -c`).
2. **`local_http`**: si defines `DEBT_RADAR_URL`, solo permite hosts **loopback** (`127.0.0.1`, `localhost`, `::1`) salvo que se habilite explícitamente en código (`AllowRemote: true`).
3. **`builtin_offline`**: escáner estático integrado sin red que detecta marcadores de deuda (`TODO`, `FIXME`, `HACK`, `XXX`, `DEPRECATED`), archivos >600 líneas, invocaciones inseguras (`sh -c`, `bash -c`, `eval(`) y posibles secretos/claves privadas.

Plantilla de Conclave incluida: `plans/debt-radar-audit.json`.

## 2. Servidor MCP Local (`sentinel mcp`)

Herramientas expuestas:
- `sentinel_evaluate_policy`: evalúa comandos contra `sentinel-policy` (Rust fail-closed) sin ejecutarlos.
- `sentinel_debt_radar_scan`: escaneo de deuda técnica y secretos (`save_memory: true` opcional).
- `sentinel_memory_search` / `sentinel_memory_add`: memoria vectorial SQLite local offline.
- `sentinel_license_status`: verifica licencia offline Ed25519 (fail-closed a Community AGPL-3.0-only).

## 3. Configuraciones drop-in para cualquier entorno

- **Claude Desktop / Cursor / Zed / Antigravity:** [`integrations/mcp-universal.json`](../integrations/mcp-universal.json)
- **VS Code (`.vscode/mcp.json`):** [`integrations/vscode-mcp.json`](../integrations/vscode-mcp.json)
- **Hermes Agent (VPS):** [`integrations/hermes-mcp.yaml`](../integrations/hermes-mcp.yaml)
