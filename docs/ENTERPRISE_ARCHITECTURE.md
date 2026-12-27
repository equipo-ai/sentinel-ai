# Arquitectura Enterprise & Monetización — Sentinel-IA

Este documento define la base técnica del modelo de negocio **Dual Licensing (AGPL-3.0 + Enterprise)** implementado sin dependencias externas en Sentinel-IA.

---

## 1. Ediciones y Licenciamiento Offline (`internal/licensing/`)

Sentinel-IA verifica licencias comerciales **100% offline** mediante firmas criptográficas **Ed25519** (`crypto/ed25519` de Go stdlib). Nunca hace *phone-home* ni envía telemetría fuera del equipo del cliente.

- **Formato del token:** `<base64url(LicensePayload JSON)>.<base64url(Ed25519 signature)>`.
- **Comportamiento *Fail-Closed*:** Si el archivo no existe, la firma falla, la clave pública es inválida o el token ha expirado, el motor degrada limpiamente a `community` (`AGPL-3.0-only`).
- **Ediciones soportadas:**
  - `community`: núcleo completo AGPL-3.0, Policy Engine Rust, Seatbelt/Docker Kali, Ollama, memoria vectorial SQLite y planes `tier: "community"`.
  - `enterprise`: licencia comercial sin obligaciones copyleft AGPL-3.0 + planes `tier: "enterprise"` (`conclave_plans`) + integración con **Sentinel Hub**.
  - `white_label`: rebranding para consultoras de seguridad (`features: ["*"]`).

```bash
# Consultar estado de licencia actual
./bin/sentinel license status --file .sentinel/license.key --pubkey "<BASE64_ED25519_PUBKEY>"
```

---

## 2. Planes de Conclave (`internal/plans/` y `plans/`)

Los **Planes de Conclave** son plantillas JSON versionadas y reutilizables que encadenan pasos de auditoría. **Cada paso pasa obligatoriamente por `Conclave.Review` y el Policy Engine en Rust (`sentinel-policy`)** — ningún plan puede saltarse las reglas ROE ni Seatbelt/eBPF.

| Plan | Tier | Descripción |
|------|------|-------------|
| [`plans/recon-baseline.json`](../plans/recon-baseline.json) | `community` | Verificación de *User Garden*, `nmap -sV` en ROE y lookup DNS |
| [`plans/soc2-audit-enterprise.json`](../plans/soc2-audit-enterprise.json) | `enterprise` | Flujo de evidencias técnicas SOC 2 (headers HTTP, puertos, rutas web en Kali/eBPF) |

```bash
./bin/sentinel plan list
./bin/sentinel plan run --file plans/recon-baseline.json --target 203.0.113.0/24 --garden ~/Projects
```

---

## 3. Contrato API Planificado para **Sentinel Hub** (SaaS de Gestión)

**Sentinel Hub** es un plano de control opcional para clientes Enterprise (CISOs y equipos de seguridad) que **mantiene la ejecución 100% local**:

- `GET /v1/policies/bundle` — descarga de políticas firmadas y feeds de reglas eBPF/Seatbelt.
- `POST /v1/audit/sync` — sincronización opcional (cifrada TLS) de resúmenes de `.sentinel/audit.jsonl` (sin código fuente ni credenciales).
- `GET /v1/plans/catalog` — catálogo comercial de **Planes de Conclave** firmados.
- `POST /v1/licenses/validate` — emisión y renovación de tokens Ed25519 offline.
