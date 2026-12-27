# Guía de Contribución (`CONTRIBUTING.md`)

¡Gracias por ayudar a mejorar **Sentinel-IA**! Al contribuir a una plataforma de seguridad ofensiva, seguimos la misma cultura de revisión cruzada que nuestra arquitectura (**The Conclave**): ninguna mejora funcional justifica debilitar una garantía de seguridad.

---

## Principios de Ingeniería (Invariantes)

1. **Cero dependencias externas en el núcleo:**
   - `go.mod` permanece libre de módulos externos (Go `stdlib` + CGo contra `-lsqlite3`).
   - `security/rust-sandbox/Cargo.toml` usa exclusivamente Rust `std`.
2. **Estrictamente *Fail-Closed*:**
   - Ante error de parseo, fallo del motor de políticas, fallo de Seatbelt o rechazo del sandbox, **nunca** hagas fallback a ejecución sin sandbox.
3. **Sin invocación de shell (`sh -c`):**
   - Nunca pases entrada de usuario o salida de un LLM a un shell del sistema. Pasa siempre `argv` estructurado.
4. **Autoridad separada del razonamiento:**
   - Cualquier nueva integración de IA (Ollama u otros modelos) debe entregar propuestas que pasen por `Conclave.Review` / `sentinel-policy`.

---

## Entorno de Desarrollo y Pruebas

```bash
# Compilar Rust + Go
make build

# Ejecutar todas las pruebas (Rust + Go + CGo SQLite + IPC Conclave)
make test

# Pruebas por separado
cargo test --manifest-path security/rust-sandbox/Cargo.toml
go test -v ./...

# Lanzar demo integral
make demo

# Desarrollo de la UI (Tauri v2 + Svelte)
make ui-install
make ui-dev
```

---

## Flujo de Trabajo y Pull Requests

1. Haz un fork o crea una rama descriptiva (`feat/ebpf-loader`, `fix/seatbelt-rule`, `docs/roe-update`).
2. Mantén los cambios enfocados al módulo correspondiente a su rol:
   - `internal/protocol/` / `docs/` — **The Architect**
   - `internal/agent/` / `internal/storage/` — **The Core Engineer**
   - `security/rust-sandbox/` / `internal/security/` — **The Security Specialist**
   - `ui/` — **The Interface Designer**
   - `internal/runtime/` / `internal/ollama/` — **The Integration Lead**
3. Si modificas reglas de seguridad o el protocolo JSON, añade pruebas unitarias y actualiza [`docs/protocol.md`](docs/protocol.md).
4. Asegúrate de que `make test` y `make build` pasen sin advertencias.

---

## Checklist de Seguridad para PRs

- [ ] No se añaden dependencias externas en `go.mod` ni en `security/rust-sandbox/Cargo.toml`.
- [ ] Cualquier nueva regla en `security/rust-sandbox/src/policy.rs` incluye test de **DENY** y test de **ALLOW**.
- [ ] Ninguna ruta de ejecución evita `Conclave.Review` ni registra secretos en `.sentinel/audit.jsonl`.
- [ ] Los cambios de UI mantienen `split_command_line` (sin `sh -c`) y la CSP restrictiva en `tauri.conf.json`.
- [ ] La documentación relevante (`README.md`, `SECURITY.md`, `docs/`) está sincronizada con el código.
