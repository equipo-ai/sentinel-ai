# Sentinel-IA — Architecture

## 1. Vision & Differentiation

**Sentinel-IA** is an Offensive Security AI Workbench designed from first principles for **authorized, legal security assessments** with **Secure-by-Default** enforcement. Unlike ad-hoc agent wrappers that rely solely on post-hoc blocklists or manual user configuration, Sentinel-IA separates *reasoning* (AI agents) from *authority* (a compiled Rust Policy Engine and OS-level enforcement).

## 2. Five-Agent Hierarchy

| Role | Responsibility | Primary Stack |
|------|----------------|---------------|
| **Role 1: The Architect** | Defines system architecture, JSON Task Protocol, scope invariants, and original module boundaries. | Go, Rust |
| **Role 2: The Core Engineer** | Builds the `MessageBus`, `AgentManager`, child process lifecycle, audit log, and (Phase 4) SQLite vector memory. | Go, SQLite |
| **Role 3: The Security Specialist ("El Auditor")** | Owns the Unified Hybrid Policy Engine (`sentinel-policy`), macOS Seatbelt profile generator, Linux/Kali eBPF LSM/tracepoint policy specs, and Conclave audits. | Rust, Seatbelt, eBPF/CO-RE |
| **Role 4: The Interface Designer** | Builds the real-time native macOS control panel subscribing to `MessageBus` and audit events (Phase 4). | Tauri, Svelte |
| **Role 5: The Integration Lead** | Connects execution runtimes (native macOS Seatbelt vs ephemeral isolated Docker Kali containers) and local LLMs (Ollama) (Phase 3). | Go, Docker API, Ollama |

## 3. Team Protocol: "The Conclave"

1. **Common Language**: All agent communication flows through versioned JSON `TaskEnvelope` messages (`internal/protocol/task.go`).
2. **Mandatory Cross-Review**: Before any agent action executes, it emits an `action_proposal` envelope. **The Conclave** submits the proposal to the Rust `sentinel-policy` engine, persists an immutable `AuditEntry` in JSONL storage, and emits an `audit_verdict` envelope.
3. **Fail-Closed Execution**: If the policy engine denies an action, cannot be invoked, or the host OS refuses sandbox creation (for example, nested `sandbox_apply` inside another sandbox), execution aborts cleanly. It never falls back to unsandboxed execution.

## 4. Hybrid Unified Policy Engine

Instead of maintaining two disconnected security stacks, a single Rust crate (`security/rust-sandbox`) evaluates every AI `Intent` against the active `TargetOS` and `ScopeConfig`:

```text
AI Intent (command, args, cwd, targets, read/write paths)
        │
        ▼
  Go Conclave  ──(JSON stdin)──►  Rust sentinel-policy
        │                                │
        │                 ┌──────────────┴──────────────┐
        │                 ▼                             ▼
        │          TargetOS: macOS               TargetOS: Linux/Kali
        │          • Destructive cmd block       • Destructive cmd block
        │          • Sensitive path block        • Sensitive path block
        │          • Tool allowlist              • Tool allowlist
        │          • User Garden boundary        • Anti-self-scan guard
        │          • Anti-self-scan guard        • ROE target scope (CIDR)
        │          • ROE target scope (CIDR)     • eBPF Policy Spec +
        │          • Seatbelt (.sb) profile        isolated bridge network
        │                 │                             │
        ◄──(JSON stdout)──┴─────────────────────────────┘
        │
        ▼
  Audit Log (.sentinel/audit.jsonl) + MessageBus audit_verdict
```

### Why macOS Seatbelt + Linux eBPF?
- **macOS (XNU / Apple Silicon)**: eBPF is Linux-only. On macOS, Sentinel-IA pairs SIP protections, ASLR/DEP, and **Apple Seatbelt (`sandbox-exec`)** profiles with explicit path restrictions ("User Garden"), credential denies (`.ssh`, `.aws`, `.gnupg`, Keychains), and local-NIC **Anti-Self-Scan** checks.
- **Linux / Kali Containers**: Inside Linux environments, the engine emits a declarative `EbpfPolicySpec` targeting LSM hooks (`bprm_check_security`, `file_open`, `inode_unlink`) and syscall tracepoints (`sys_enter_execve`), paired with a reference CO-RE probe (`security/rust-sandbox/ebpf/sentinel_lsm.bpf.c`) and isolated Docker networking (`isolated-bridge-no-host-lan`).

## 5. Development Roadmap

- **Phase 1 (Implemented)**: Go core (`MessageBus`, `AgentManager`, child worker spawning, JSON `TaskEnvelope` protocol).
- **Phase 2 (Implemented)**: Rust Unified Policy Engine (`sentinel-policy`), Go↔Rust Conclave bridge, Seatbelt profile generation, fail-closed `exec`, Linux/Kali eBPF policy spec & reference probe, JSONL audit log.
- **Phase 3 (Implemented)**: Pure-stdlib Docker Engine API client (`internal/runtime`) for ephemeral hardened Kali containers on custom bridge `sentinel-net` (`enable_icc=false`, `Privileged=false`, `no-new-privileges:true`, `CapDrop=[ALL]`, `/workspace` bind mount only, zero exposed ports), Ollama REST client (`internal/ollama`) with defense-in-depth Conclave auditing, and automatic Conclave runtime routing (`auto` → `macos-seatbelt` vs `docker-kali-ebpf`).
- **Phase 4 (Implemented)**: Real CGo SQLite vector memory (`internal/storage/vector_store.go`, `embedder.go`) with exact cosine similarity, Ollama embeddings fallback (`internal/ollama`), Conclave auto-memory, CLI commands (`doctor --json`, `audit`, `memory add/search/list`), and Tauri v2 + Svelte native macOS desktop UI (`ui/`) featuring a safe non-shell Rust command bridge (`split_command_line`), interactive policy terminal, AI & semantic memory chat, and virtualized audit log viewer.
