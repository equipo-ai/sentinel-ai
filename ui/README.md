# Sentinel-IA Desktop UI (Tauri v2 + Svelte)

Native macOS control panel built by **Role 4: The Interface Designer**.

## Features
- **Terminal (`Terminal.svelte`)**: Interactive command evaluation through **The Conclave + Rust Policy Engine** with `↑`/`↓` history, `ALLOW`/`DENY` & runtime badges (`macos-seatbelt` vs `docker-kali-ebpf`), and collapsible Seatbelt `.sb` / eBPF spec drawer.
- **AI & Vector Memory (`Chat.svelte`)**: Dual-mode panel for offline **SQLite cosine-similarity semantic recall** and **Ollama AI Planner** proposals audited by The Conclave.
- **Audit Logs (`LogViewer.svelte`)**: True virtualized list (`ROW_HEIGHT = 44px`) built to stay smooth with 10,000+ audit records, with verdict filter and search.
- **Safe Tauri Rust Bridge (`src-tauri/src/lib.rs`)**: Quote-aware command tokenizer (`split_command_line`) invoking `bin/sentinel` directly with structured arguments (never `sh -c`).

## Launch on macOS
```bash
# Build Go + Rust binaries first from repo root
make build

# Install UI dependencies and launch native macOS app
cd ui
npm install
npm run tauri dev
```
