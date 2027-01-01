# Marketplace & MCP Directory Listings — Sentinel-IA

Copy-paste metadata (100% factual, zero fluff) for publishing Sentinel-IA on free developer marketplaces with active organic traffic.

---

## 1. GitHub Marketplace (`GitHub Action`)

- **Activation URL:** https://github.com/equipo-ai/sentinel-ai/releases/edit/v1.2.0
- **Action file:** `action.yml` (root of `equipo-ai/sentinel-ai`, verified with `branding.icon: shield` and `branding.color: blue`)
- **Action name:** `Sentinel-IA Debt & Secret Radar`
- **Primary category:** `Security`
- **Secondary category:** `Code quality`
- **Description:** `Zero-telemetry offline secret, unsafe shell-exec, and tech-debt scanner with GitHub Job Summary & SARIF 2.1.0 output.`
- **Steps to publish (30 seconds):**
  1. Open https://github.com/equipo-ai/sentinel-ai/releases/edit/v1.2.0
  2. Check **"Publish this Action to the GitHub Marketplace"**.
  3. Select primary category **Security** (secondary **Code quality**).
  4. Click **Update release**.

---

## 2. MCP Directories (`glama.ai`, `mcp.so`, `smithery.ai`)

| Field | Exact value |
| :--- | :--- |
| **Name** | `Sentinel-IA` |
| **Repository** | `https://github.com/equipo-ai/sentinel-ai` |
| **Homepage** | `https://sentinel.nexusaiholding.com/?lang=en` |
| **Transport** | `stdio` |
| **Command** | `sentinel mcp` |
| **Category** | `Security` / `DevSecOps` / `Static Analysis` |
| **License** | `AGPL-3.0-only` (Community) / Commercial Enterprise (offline Ed25519) |
| **Telemetry** | None (100% local execution, 0 external Go/Rust core dependencies) |

**Short summary:**
> Zero-telemetry local MCP server exposing a fail-closed Rust policy engine (`macOS Seatbelt` / `Docker Kali + eBPF CO-RE`), offline secret & technical-debt scanner (`debt-radar`), local SQLite vector memory, and offline Ed25519 license verification.

**Exposed MCP tools (5):**
1. `sentinel_evaluate_policy` — Evaluate a command against the fail-closed Rust policy engine before execution.
2. `sentinel_debt_radar_scan` — Run an offline zero-telemetry secret, shell-exec, and tech-debt scan on a local path.
3. `sentinel_memory_search` — Query local SQLite vector memory for prior scan context.
4. `sentinel_memory_add` — Store a sanitized audit note in local SQLite vector memory.
5. `sentinel_license_status` — Verify an offline Ed25519 license file.

**Submission URLs:**
- Glama: https://glama.ai/mcp/servers
- MCP.so: https://mcp.so/submit
- Smithery: https://smithery.ai/new
