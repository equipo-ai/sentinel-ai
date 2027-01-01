<div align="center">

# Sentinel-IA

### The only Offensive Security & Coding AI Workbench that never leaves your machine.

**Fail-closed Rust Policy Engine (`Seatbelt` + `eBPF CO-RE`) · Isolated Docker Kali · Local Ollama · SQLite Vector Memory · Built-in `debt-radar` · Zero-Telemetry Local MCP Server**

[![CI](https://github.com/equipo-ai/sentinel-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/equipo-ai/sentinel-ai/actions/workflows/ci.yml)
![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-Policy_Engine-000000?logo=rust&logoColor=white)
![Zero Core Deps](https://img.shields.io/badge/Core_Deps-Zero_External-10B981)
![MCP Ready](https://img.shields.io/badge/MCP-2024--11--05-22D3EE)
[![License: Dual AGPL-3.0 / Enterprise](https://img.shields.io/badge/License-AGPL--3.0_%7C_Enterprise-6366F1)](COMMERCIAL_LICENSE.md)

[**Website & Live Policy Simulator**](https://sentinel.nexusaiholding.com) · [**Enterprise Licensing**](https://sentinel.nexusaiholding.com/#ediciones) · [**Architecture**](docs/architecture.md) · [**Rules of Engagement**](docs/RULES_OF_ENGAGEMENT.md) · [**MCP & Debt-Radar**](docs/MCP_AND_DEBT_RADAR.md)

</div>

---

> **Ethical & Legal Notice:** Sentinel-IA is built exclusively for authorized security assessments, owned laboratories, and audits with explicit written permission. Read the [Rules of Engagement](docs/RULES_OF_ENGAGEMENT.md) before running against any live target.

## Why Sentinel-IA?

Cloud AI coding and security assistants send source code, findings, and network topology to third-party servers. Sentinel-IA separates **AI reasoning** from **execution authority** — every proposed command is audited by **The Conclave** and a compiled Rust policy engine in **fail-closed** mode before touching your OS or an isolated Kali container.

| Capability | **Sentinel-IA** | Cloud AI Assistants (Copilot / Claude Code / etc.) |
| :--- | :--- | :--- |
| **Code & findings privacy** | **100% local** (Ollama + SQLite + zero telemetry) | Uploaded to cloud provider servers |
| **Pre-execution policy engine** | **Compiled Rust, fail-closed** (`sentinel-policy`) | Client-side prompts / allowlists |
| **OS / kernel sandboxing** | **macOS Seatbelt + Docker Kali / eBPF CO-RE** | Direct host execution by default |
| **ROE & Anti-Self-Scan** | **Strict CIDR scope + local NIC IP blocking** | Not included |
| **Tech-debt & secret scanning** | **Built-in `debt-radar` (zero-telemetry)** | Requires external SaaS scanners |
| **Audit trail & vector memory** | **Append-only `.jsonl` + local SQLite cosine search** | Vendor cloud history |
| **Offline licensing & White Label** | **AGPL-3.0 + offline Ed25519 Enterprise** | Proprietary cloud subscription |

---

## Architecture

```text
   ┌──────────────────────────────────────────────────────────────────────┐
   │  Native Desktop UI (Tauri v2 + Svelte) · VS Code · Zed · Any MCP     │
   │          Terminal │ AI & Vector Memory │ Virtualized Audit Logs      │
   └──────────────────────────────────┬───────────────────────────────────┘
                                      │ argv / stdio JSON-RPC (no `sh -c`)
                                      ▼
   ┌──────────────────────────────────────────────────────────────────────┐
   │                      Go Core (`cmd/sentinel`)                        │
   │  MessageBus · AgentManager · The Conclave · Auto-Router · MCP Server │
   │     Offline Ed25519 Licensing · Debt-Radar · Conclave Plans          │
   └───────────┬──────────────────┬──────────────────┬────────────────────┘
               │                  │                  │
               ▼                  ▼                  ▼
   ┌──────────────────┐  ┌─────────────────┐  ┌──────────────────────────┐
   │ Rust Policy      │  │ Local Ollama    │  │ Local Data Plane         │
   │ `sentinel-policy`│  │ (strict JSON)   │  │ SQLite Vector DB (CGo)   │
   │ FAIL-CLOSED      │  │ + Fallback      │  │ + Immutable JSONL Audit  │
   └────────┬─────────┘  └─────────────────┘  └──────────────────────────┘
            │
   ┌────────┴──────────┐
   ▼                   ▼
macOS Seatbelt     Docker Kali (`sentinel-net`)
(User Garden,      (CapDrop ALL, ICC off, /workspace only,
deny default)      eBPF LSM CO-RE spec `sentinel_lsm.bpf.c`)
```

### Core Engineering Highlights
- **Zero external dependencies in Go & Rust core** (`go.mod` uses pure Go stdlib + CGo against system `-lsqlite3`; `sentinel-policy` uses pure Rust `std` including its own JSON parser/serializer and Docker Engine API client with 8-byte multiplexed stream demuxing).
- **Defense-in-depth for AI outputs:** proposals from Ollama are treated as untrusted inputs and cannot bypass **The Conclave**, User Garden boundaries, or ROE scopes.
- **Built-in `debt-radar` (3 fail-closed modes):** `local_cli` → `local_http` (loopback-only by default) → `builtin_offline` static scanner for tech debt markers, large files, dynamic shell execution, and hardcoded secrets.
- **Drop-in Local MCP Server (`sentinel mcp`):** exposes 5 zero-telemetry tools over `stdio` JSON-RPC 2.0 compatible with VS Code, Cursor, Zed, Claude Desktop, Antigravity, and Hermes Agent.

---

## Quick Start (60 seconds)

### Requirements
- **Go 1.24+** (`CGO_ENABLED=1`) and **Rust / Cargo** (2021 edition)
- **macOS** with `xcode-select` (Apple Silicon M2 tested) or Linux
- *Optional:* **Docker** (isolated Kali containers), **Ollama** (local LLM), **Node.js + npm** (Tauri v2 UI & VS Code tests)

```bash
git clone https://github.com/equipo-ai/sentinel-ai.git
cd sentinel-ai

# 1. Build Rust policy engine (sentinel-policy) & Go CLI (bin/sentinel)
make build

# 2. Run the full verification suite (Rust fmt/clippy/test, Go vet/-race, VS Code tests)
make verify-all

# 3. Diagnose local capabilities (Seatbelt, Docker, Ollama, SQLite, License)
./bin/sentinel doctor

# 4. Run the interactive Phase 1–4 demo (Conclave + auto-routing + vector memory)
./bin/sentinel demo
```

### Launch the Native Desktop App (Tauri v2 + Svelte)

```bash
make ui-install && make ui-dev
```

---

## Key CLI Commands

```bash
# Policy evaluation & sandboxed execution (macOS Seatbelt, fail-closed)
./bin/sentinel eval --target 203.0.113.0/24 -- nmap -sV 203.0.113.10
./bin/sentinel exec --cwd ~/Projects --garden ~/Projects -- ls -la

# Isolated Kali Linux container on sentinel-net (--internal disables egress)
./bin/sentinel kali up --project ~/Projects
./bin/sentinel kali exec --project ~/Projects --target 203.0.113.0/24 -- nmap -sV 203.0.113.10
./bin/sentinel kali down

# Untrusted local LLM planning gated by The Conclave
./bin/sentinel ask --model llama3.2 --target 203.0.113.0/24 --prompt "scan 203.0.113.10 for open services"

# Offline technical debt & secret scan (zero telemetry)
./bin/sentinel debt-radar --path . --json --save-memory

# Local MCP Server over stdio (drop-in configs in integrations/)
./bin/sentinel mcp

# Offline semantic memory & audit trail
./bin/sentinel memory add --text "Verified TLS config on 203.0.113.10"
./bin/sentinel memory search --query "TLS 203.0.113.10" --limit 5
./bin/sentinel audit --limit 20

# Offline Ed25519 licensing & Conclave Plan templates
./bin/sentinel license status
./bin/sentinel plan list
./bin/sentinel plan run --file plans/recon-baseline.json --target 203.0.113.0/24 --garden ~/Projects
```

### Universal MCP Integration

Ready-to-use configs live in [`integrations/`](integrations/):
- **VS Code (`.vscode/mcp.json`):** [`integrations/vscode-mcp.json`](integrations/vscode-mcp.json)
- **Cursor / Zed / Claude Desktop / Antigravity:** [`integrations/mcp-universal.json`](integrations/mcp-universal.json)
- **Hermes Agent:** [`integrations/hermes-mcp.yaml`](integrations/hermes-mcp.yaml)

---

## Enterprise & White Label Editions

Sentinel-IA uses **Dual Licensing** — transparent open-source community code paired with offline **Ed25519** commercial licenses (zero phone-home, zero tracking) for organizations that do not want AGPL-3.0 copyleft obligations.

| Edition | Price | Highlights |
| :--- | :--- | :--- |
| **Community Edition** (`AGPL-3.0-only`) | **0 €** | Full Go + Rust core, Seatbelt & Docker Kali, Ollama, SQLite memory, `debt-radar`, local MCP server, community plans |
| **Enterprise Solo** (`1 seat · 12 mo`) | **149 €/year** | Proprietary internal/commercial use without AGPL-3.0, offline Ed25519 key, `enterprise` Conclave plans (e.g., SOC 2) |
| **Enterprise Team** (`up to 5 seats · 12 mo`) | **490 €/year** | Everything in Solo for up to 5 seats (**98 €/seat**, 34% savings) + priority support SLA |
| **White Label** (`>5 seats · custom`) | **From 1,990 €/year** | Full rebranding (signed & notarized `.app`), private plan catalogs, SIEM/Jira integrations, NDA & invoicing |

- **Buy or request a private demo:** [https://sentinel.nexusaiholding.com/#ediciones](https://sentinel.nexusaiholding.com/#ediciones)
- **Commercial licensing details:** [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)
- **Enterprise contact:** `contacto@nexusaiholding.com`

---

## Repository Structure

```text
sentinel-ai/
├── cmd/
│   ├── sentinel/            # Main CLI, Conclave runner, debt-radar & MCP server
│   ├── license-tool/        # Offline Ed25519 keygen / issue / verify CLI
│   └── lead-server/         # Optional self-hosted lead, PayPal & Mail webhook backend
├── internal/
│   ├── agent/               # MessageBus, AgentManager & 5-agent hierarchy
│   ├── integrations/        # Runtime probes (Seatbelt / Docker Kali) & debt-radar client
│   ├── licensing/           # Offline Ed25519 signature verification (fail-closed)
│   ├── mcpserver/           # Pure stdlib JSON-RPC 2.0 MCP server (stdio)
│   ├── ollama/              # Local Ollama REST client & fallback embedder
│   ├── plans/               # Audited Conclave Plan loader & runner
│   ├── protocol/            # TaskEnvelope, PolicyRequest & PolicyDecision schemas
│   ├── runtime/             # Pure Go Docker Engine API client & Kali lifecycle
│   ├── security/            # Go↔Rust PolicyBridge & The Conclave
│   └── storage/             # Append-only JSONL AuditLog & SQLite VectorStore (CGo)
├── security/rust-sandbox/   # sentinel-policy engine + eBPF LSM CO-RE probe
├── ui/                      # Native Tauri v2 + Svelte desktop application
├── editors/                 # VS Code extension & Zed task presets
├── integrations/            # Drop-in MCP configs (VS Code, universal, Hermes)
├── plans/                   # Built-in Conclave Plan JSON templates
├── landing/                 # Zero-tracker static website + legal pages
├── scripts/                 # macOS signing/notarization & VPS setup helpers
├── docs/                    # Architecture, protocol, ROE, PayPal & MCP docs
├── .github/                 # CI/CD workflows, templates & Code of Conduct
├── COMMERCIAL_LICENSE.md    # Dual-licensing commercial terms
├── CONTRIBUTING.md          # Contribution guide & PR standards
├── SECURITY.md              # Threat model & responsible disclosure
└── LICENSE                  # GNU AGPL-3.0-only
```

---

## GitHub Action (CI/CD)

Run zero-telemetry secret, unsafe shell-exec, and tech-debt checks directly on every PR — with native GitHub Job Summaries, **SARIF 2.1.0** output, and SHA256-verified multi-arch Linux binaries:

```yaml
name: Sentinel-IA Debt & Secret Radar
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: sentinel
        uses: equipo-ai/sentinel-ai@v1.2.0
        with:
          path: "."
          fail-on-critical: "true"
          fail-on-high: "false"
          min-score: "0"
          sarif-file: "sentinel-debt-radar.sarif"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.sentinel.outputs.sarif-file }}
```

---

## Documentation

- [Architecture Overview](docs/architecture.md) · [Protocol v1](docs/protocol.md)
- [Rules of Engagement (ROE)](docs/RULES_OF_ENGAGEMENT.md) · [Security Policy](SECURITY.md)
- [Enterprise Architecture](docs/ENTERPRISE_ARCHITECTURE.md) · [Commercial License](COMMERCIAL_LICENSE.md)
- [MCP Server & Debt-Radar Guide](docs/MCP_AND_DEBT_RADAR.md)
- [Marketplace & MCP Directory Listings](docs/MARKETPLACE_LISTINGS.md)
- [PayPal Hybrid Gateway Setup](docs/PAYPAL_SETUP.md)
- [macOS Packaging & Notarization](docs/MACOS_PACKAGING.md)

---

## License

Dual-licensed under **[GNU AGPL-3.0-only](LICENSE)** (Community Edition) and the **[Sentinel-IA Commercial / Enterprise License](COMMERCIAL_LICENSE.md)**.

If Sentinel-IA helps protect your stack, consider giving the repo a **star** ⭐ to support zero-telemetry, local-first security tooling.
