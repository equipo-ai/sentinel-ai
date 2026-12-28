# Playbook de 7 Días — Primeros 100 Usuarios para Sentinel-IA

Objetivo realista sin spam:
- **40–60 usuarios / GitHub stars** desde lanzamientos técnicos (Show HN, Reddit, X).
- **25–35 leads directos** de startups con Escaneo Express Gratis (`scripts/growth/express_report.sh`).
- **20–30 usuarios recurrentes** desde directorios MCP (`sentinel mcp`).
- **Meta de ingresos inicial:** convertir 3–5 leads de Escaneo Express en **Auditoría Profunda (199 € pago único)** o **Enterprise Solo (149 €/año)**.

---

## Plan Diario (7 Días)

| Día | Acción Principal | Objetivo |
| :--- | :--- | :--- |
| **Día 1** | Publicar **Release `v1.0.0`** (hecho) + **Hilo X/Twitter** (EN + ES) + 10 DMs humanos a founders que acaban de lanzar | 10–15 visitas, 2–3 escaneos gratis |
| **Día 2** | Publicar **Show HN** (EN) en horario pico (`14:00–16:00 CET`) y responder cada comentario técnico | 25–45 stars / primeros clones |
| **Día 3** | Publicar en **`r/SideProject`**, **`r/SaaS`** (enfoque Express Scan) y **`r/golang` / `r/rust`** (enfoque 0 deps + Seatbelt/eBPF) | 15–25 usuarios |
| **Día 4** | Enviar PR/ficha a **directorios MCP** (`awesome-mcp-servers`, `glama.ai`, `mcp.so`) | 10–20 usuarios orgánicos |
| **Día 5** | 15 DMs personalizados en LinkedIn a CTOs/Founders de startups (1–15 personas) con oferta gratis | 3–5 leads reales |
| **Día 6** | Entregar informes `express_report.sh` en <1h a todos los leads + ofrecer **Auditoría Profunda 199 €** | 1–3 primeras ventas |
| **Día 7** | Publicar mini caso real anonimizado (*"Encontramos X secretos y Y fallos en 3 min"*) en X + LinkedIn | Consolidar 100+ usuarios |

---

## 1. Show HN (Inglés)

**URL:** `https://github.com/equipo-ai/sentinel-ai`  
**Title:** `Show HN: Sentinel-IA – Fail-closed Rust/Go security AI workbench & local MCP server`

**First comment:**
```text
Hi HN, I built Sentinel-IA because cloud AI coding/security tools send source code and findings straight to third-party servers, and most local wrappers run commands directly on the host.

What makes it different:
- Zero external dependencies in the Go & Rust core (pure Go stdlib + pure Rust `std`, including our own JSON parser and Docker Engine API client with 8-byte multiplexed stream demuxing).
- Fail-closed Rust policy engine (`sentinel-policy`) gating every command via macOS Seatbelt (`deny default`, User Garden) or isolated Docker Kali (`CapDrop ALL`, eBPF LSM CO-RE spec).
- Local Ollama planning treated as untrusted input — even hallucinated paths like `/bin` are blocked pre-execution.
- Built-in `debt-radar` (zero-telemetry static scanner for tech debt & leaked secrets) + drop-in local MCP server (`sentinel mcp`).
- Offline SQLite vector memory (`CGo` against `-lsqlite3`) and native Tauri v2 + Svelte UI.

Dual licensed: AGPL-3.0-only for Community Edition, offline Ed25519 keys for Enterprise.
CI is green across Ubuntu, Linux eBPF CO-RE compile, and macOS Suite.

If you want a quick free Express Scan of a public repo: https://sentinel.nexusaiholding.com/?lang=en
Would love brutal feedback on the policy engine and threat model (`SECURITY.md`).
```

---

## 2. Reddit Posts

### A. Técnico (`r/golang`, `r/rust`, `r/netsec`, `r/selfhosted`)
**Title:** `I built a fail-closed Offensive Security AI Workbench with 0 external deps in the Go + Rust core (Seatbelt, Docker Kali/eBPF, MCP)`

```text
Hey folks — sharing Sentinel-IA v1.0.0 (AGPL-3.0), built to solve a specific annoyance: letting local LLMs help with authorized security audits without giving them raw host execution or leaking code to the cloud.

Highlights:
- Go 1.24 stdlib core + pure Rust `std` policy engine (custom JSON parser, zero crates).
- Pure Go Docker Engine API client for ephemeral Kali containers (`CapDrop ALL`, isolated bridge network).
- macOS Seatbelt (`sandbox-exec` deny-default) + Linux eBPF LSM CO-RE probe (`sentinel_lsm.bpf.c`).
- Built-in zero-telemetry `debt-radar` scanner and stdio MCP server (`sentinel mcp`) with drop-in configs for VS Code, Cursor, Zed, and Claude Desktop.
- Local SQLite vector memory (CGo `-lsqlite3`).

Repo: https://github.com/equipo-ai/sentinel-ai
Release v1.0.0: https://github.com/equipo-ai/sentinel-ai/releases/tag/v1.0.0
Feedback on the Rust policy rules and eBPF hooks is very welcome.
```

### B. Founders (`r/SideProject`, `r/SaaS`)
**Title:** `Shipping a startup? Free 5-min security & secret scan for your public GitHub repo (zero telemetry)`

```text
Before launching a SaaS, it is way too easy to accidentally ship hardcoded API keys, unsafe shell execs, or massive tech debt.

I built Sentinel-IA (open-source core on GitHub) and set up a free Express Scan for public repos — no card, no sales call, just a clear report of critical issues straight to your email:
https://sentinel.nexusaiholding.com/?lang=en

If anyone wants me to scan their repo today and give concrete fix notes in the comments, drop your public GitHub link!
```

---

## 3. Hilo de X / Twitter (5 posts)

### English (enlace: `https://sentinel.nexusaiholding.com/?lang=en`)
1. `Most AI coding & security tools send your source code to the cloud and run commands straight on your host. We built Sentinel-IA v1.0.0: a fail-closed Offensive Security AI Workbench that never leaves your machine. 🧵👇`
2. `1/ Zero external deps in the Go + Rust core. Pure Rust JSON parser, pure Go Docker Engine API client, CGo SQLite vector memory. Small enough to audit in an afternoon.`
3. `2/ Every command (and every Ollama suggestion) goes through The Conclave + Rust policy engine before execution: macOS Seatbelt (deny default) or isolated Docker Kali with an eBPF LSM CO-RE probe.`
4. `3/ Built-in zero-telemetry debt-radar scanner + local stdio MCP server (`sentinel mcp`). Drop-in configs for VS Code, Cursor, Zed & Claude Desktop.`
5. `4/ AGPL-3.0 open source on GitHub: https://github.com/equipo-ai/sentinel-ai — Want a free 5-min Express Scan of your public repo before launch? https://sentinel.nexusaiholding.com/?lang=en`

### Español (enlace: `https://sentinel.nexusaiholding.com/`)
1. `La mayoría de IAs de código y pentesting suben tu código a la nube y ejecutan comandos directo en tu máquina. Lanzamos Sentinel-IA v1.0.0: seguridad ofensiva con IA que NO sale de tu equipo. 🧵👇`
2. `1/ Cero dependencias externas en el núcleo Go + Rust. Parser JSON propio, cliente Docker Engine API nativo y memoria vectorial SQLite local.`
3. `2/ Cada comando (y cada propuesta de Ollama) pasa por The Conclave + Policy Engine en Rust en modo fail-closed: macOS Seatbelt o Docker Kali aislado con sonda eBPF CO-RE.`
4. `3/ Incluye escáner debt-radar sin telemetría y servidor MCP local (sentinel mcp) listo para VS Code, Cursor, Zed y Claude Desktop.`
5. `4/ Código abierto AGPL-3.0: https://github.com/equipo-ai/sentinel-ai — Pide un Escaneo Express GRATIS de tu repo público antes de lanzar: https://sentinel.nexusaiholding.com/`

---

## 4. DMs Humanos 1-a-1 (Cero spam, valor primero)

> **Regla de oro:** **Nunca menciones `199 €` en el primer mensaje en frío.** Ofrece primero el Escaneo Express gratuito (o comparte un hallazgo real breve). El upsell de `199 €` va únicamente *después* de entregar valor real dentro de `report.md`.

**Español (X / LinkedIn):**
> Hola [Nombre], vi el lanzamiento de [Producto]. Construimos Sentinel-IA (seguridad sin telemetría en Rust/Go) y estoy haciendo 5 Escaneos Express gratuitos de repos públicos para detectar claves expuestas o fallos críticos antes de que escaléis. ¿Te paso el informe sin compromiso? https://sentinel.nexusaiholding.com/

**English (X / LinkedIn):**
> Hey [Name], congrats on launching [Product]! I built Sentinel-IA (zero-telemetry Rust/Go security workbench) and I’m offering 5 free Express scans of public repos to catch leaked keys or critical flaws before scale. Want me to send yours over? https://sentinel.nexusaiholding.com/?lang=en

### Cómo entregar el informe en 5 segundos cuando entre un lead
```bash
./scripts/growth/express_report.sh \
  --repo "https://github.com/startup/repo" \
  --email "founder@startup.com" \
  --lang es # o 'en'
```
Revisa `report.md` y envía `email_body.txt` adjuntando `report.md` (incluye el CTA natural a **Auditoría Profunda — 199 € pago único**).

---

## 5. Ficha para Directorios MCP (`awesome-mcp-servers`, `glama.ai`, `mcp.so`)

- **Name:** `Sentinel-IA`
- **Repository:** `https://github.com/equipo-ai/sentinel-ai`
- **Homepage:** `https://sentinel.nexusaiholding.com/?lang=en`
- **Transport:** `stdio` (`sentinel mcp`)
- **Category:** Security / DevSecOps / Static Analysis
- **Description:** Zero-telemetry local MCP server exposing a fail-closed Rust policy engine (`sentinel_evaluate_policy`), offline technical debt & secret scanner (`sentinel_debt_radar_scan`), local SQLite vector memory, and offline Ed25519 license verification.
- **License:** Dual (`AGPL-3.0-only` / Commercial Enterprise)
