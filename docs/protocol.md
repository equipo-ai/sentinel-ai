# Sentinel-IA — JSON Task & Policy Protocol (`v1`)

All communication between agents, child worker processes, and the Rust `sentinel-policy` engine uses UTF-8 JSON.

## 1. `TaskEnvelope` (Agent ↔ Agent / Bus ↔ Worker)

```json
{
  "id": "env-01",
  "type": "action_proposal",
  "from": "core_engineer",
  "to": "security_specialist",
  "timestamp": "2026-12-25T06:00:00Z",
  "correlation_id": "corr-01",
  "payload": {}
}
```

### Roles
- `architect`
- `core_engineer`
- `security_specialist`
- `interface_designer`
- `integration_lead`

### Message Types
- `task_assign`
- `action_proposal`
- `audit_verdict`
- `worker_ping`
- `worker_pong`
- `status_update`
- `error`

## 2. `PolicyRequest` (Go Conclave → Rust `sentinel-policy` stdin)

```json
{
  "request_id": "req-01",
  "target_os": "macos",
  "execution_mode": "native_sandbox",
  "intent": {
    "command": "nmap",
    "args": ["-sV", "203.0.113.10"],
    "cwd": "/Users/alice/Projects",
    "targets": ["203.0.113.10"],
    "read_paths": [],
    "write_paths": []
  },
  "scope": {
    "allowed_targets": ["203.0.113.0/24"],
    "allowed_garden_paths": ["/Users/alice/Projects", "/Users/alice/Desktop"],
    "allowed_tools": [],
    "local_host_ips": ["192.168.1.42"]
  }
}
```

- `target_os`: `"macos"` | `"linux"`
- `execution_mode`: `"native_sandbox"` | `"kali_container"`

## 3. `PolicyDecision` (Rust `sentinel-policy` stdout → Go Conclave)

```json
{
  "request_id": "req-01",
  "allowed": true,
  "target_os": "macos",
  "execution_mode": "native_sandbox",
  "runtime": "macos-seatbelt",
  "rule_id": "RULE_ALLOWED",
  "risk_level": "medium",
  "reason": "Authorized by macOS Seatbelt policy engine.",
  "seatbelt_profile": "(version 1)\n(deny default)\n...",
  "ebpf_policy": null
}
```

- `runtime` (enriched by Go Conclave auto-router): `"macos-seatbelt"` | `"docker-kali-ebpf"`.
- Passing `target_os: "auto"` lets Conclave route offensive tools (`nmap`, `sqlmap`, `gobuster`, `ffuf`, `nuclei`, `nikto`, `httpx`, `nc`, `hydra`, `msfconsole`) to `linux` / `kali_container` (`docker-kali-ebpf`), and all other tools to `macos` / `native_sandbox` (`macos-seatbelt`).

### Rule IDs
| Rule ID | Effect | Risk Level |
|---------|--------|------------|
| `RULE_EMPTY_COMMAND` | Deny | `high` |
| `RULE_DESTRUCTIVE_OR_PRIVILEGED_CMD` | Deny | `critical` |
| `RULE_SENSITIVE_PATH` | Deny | `critical` |
| `RULE_TOOL_NOT_ALLOWLISTED` | Deny | `high` |
| `RULE_USER_GARDEN_VIOLATION` | Deny | `high` |
| `RULE_ANTI_SELF_SCAN` | Deny | `critical` |
| `RULE_TARGET_OUT_OF_SCOPE` | Deny | `high` |
| `RULE_ALLOWED` | Allow | `low` / `medium` |

## 4. `EbpfPolicySpec` (Generated for `target_os: "linux"`)

```json
{
  "blocked_syscalls": ["unlink", "unlinkat", "rmdir", "mount", "ptrace", "setuid", "kexec_load"],
  "monitored_syscalls": ["execve", "execveat", "openat", "connect"],
  "denied_paths": ["/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/root/.ssh", ".ssh", ".aws", ".gnupg"],
  "lsm_hooks": ["bprm_check_security", "file_open", "inode_unlink"],
  "allowed_binaries": ["nmap"],
  "network_isolation": "isolated-bridge-no-host-lan"
}
```

## 5. `AuditEntry` (`.sentinel/audit.jsonl`)

Each line in the append-only JSONL audit log records:
```json
{
  "timestamp": "2026-12-25T06:00:00Z",
  "envelope_id": "env-01",
  "actor": "core_engineer",
  "request": {},
  "decision": {}
}
```

## 6. `MemoryRecord` & `ScoredMemory` (`.sentinel/memory.db`)

Stored in SQLite with little-endian float32 `BLOB` embeddings (`256`-dim local feature hashing by default, or Ollama `/api/embeddings` when available):
```json
{
  "record": {
    "id": "mem-1735100000000-0001",
    "summary": "[ALLOW] docker-kali-ebpf nmap -sV 203.0.113.10 (rule=RULE_ALLOWED)",
    "metadata": {
      "rule_id": "RULE_ALLOWED",
      "runtime": "docker-kali-ebpf",
      "allowed": "true",
      "command": "nmap",
      "target_os": "linux"
    },
    "created_at": "2026-12-25T06:00:00Z"
  },
  "score": 0.742
}
```
