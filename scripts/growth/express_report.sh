#!/usr/bin/env bash
set -euo pipefail

REPO=""
EMAIL=""
LANG_CODE="es"
OUT_DIR="/tmp/sentinel-express-reports"
CHECKOUT_URL=""
SENTINEL_BIN="./bin/sentinel"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) REPO="${2:-}"; shift 2 ;;
    --email) EMAIL="${2:-}"; shift 2 ;;
    --lang) LANG_CODE="${2:-es}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --checkout-url) CHECKOUT_URL="${2:-}"; shift 2 ;;
    --sentinel-bin) SENTINEL_BIN="${2:-}"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 --repo <url_or_path> --email <email> [--lang es|en] [--out-dir <dir>] [--checkout-url <url>] [--sentinel-bin <path>]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ -z "$REPO" || -z "$EMAIL" ]]; then
  echo "Error: --repo and --email are required." >&2
  exit 1
fi
if [[ "$LANG_CODE" != "es" && "$LANG_CODE" != "en" ]]; then
  echo "Error: --lang must be 'es' or 'en'." >&2
  exit 1
fi
if [[ -z "$CHECKOUT_URL" ]]; then
  if [[ "$LANG_CODE" == "en" ]]; then
    CHECKOUT_URL="https://sentinel.nexusaiholding.com/?lang=en#oferta"
  else
    CHECKOUT_URL="https://sentinel.nexusaiholding.com/#oferta"
  fi
fi
if [[ ! -x "$SENTINEL_BIN" ]]; then
  echo "Error: sentinel binary not executable at $SENTINEL_BIN (run 'make build')." >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
TARGET_DIR="$REPO"
TMPDIR_CLONE=""

cleanup() {
  if [[ -n "$TMPDIR_CLONE" && -d "$TMPDIR_CLONE" ]]; then
    rm -rf "$TMPDIR_CLONE"
  fi
}
trap cleanup EXIT

if [[ "$REPO" =~ ^https?:// ]]; then
  TMPDIR_CLONE="$(mktemp -d)"
  TARGET_DIR="$TMPDIR_CLONE/repo"
  echo "[express-report] Cloning $REPO (shallow, read-only)..."
  GIT_TERMINAL_PROMPT=0 git clone --depth 1 --single-branch "$REPO" "$TARGET_DIR" >/dev/null
fi

if [[ ! -e "$TARGET_DIR" ]]; then
  echo "Error: target path not found: $TARGET_DIR" >&2
  exit 1
fi

SCAN_JSON="$OUT_DIR/scan.json"
REPORT_MD="$OUT_DIR/report.md"
EMAIL_TXT="$OUT_DIR/email_body.txt"

"$SENTINEL_BIN" debt-radar --path "$TARGET_DIR" --json > "$SCAN_JSON"

python3 - "$SCAN_JSON" "$REPORT_MD" "$EMAIL_TXT" "$REPO" "$EMAIL" "$LANG_CODE" "$CHECKOUT_URL" <<'PY'
import json, sys, datetime

scan_path, report_path, email_path, repo, email, lang, checkout_url = sys.argv[1:8]
data = json.load(open(scan_path))
score = data.get("score", 0)
files = data.get("scanned_files", 0)
summary = data.get("summary", {})
findings = data.get("findings", [])

sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
top_findings = sorted(findings, key=lambda f: sev_order.get(f.get("severity", "low").lower(), 9))[:15]
today = datetime.date.today().isoformat()

if lang == "en":
    lines = [
        f"# Sentinel-IA Express Security Report",
        "",
        f"- **Repository:** `{repo}`",
        f"- **Prepared for:** `{email}`",
        f"- **Date:** {today}",
        f"- **Engine:** Sentinel-IA `debt-radar` (`{data.get('mode', 'builtin_offline')}`, zero-telemetry)",
        f"- **Files scanned:** {files}",
        f"- **Security & Debt Score:** **{score}/100**",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "| :--- | :---: |",
        f"| **Critical** | {summary.get('critical', 0)} |",
        f"| **High** | {summary.get('high', 0)} |",
        f"| **Medium** | {summary.get('medium', 0)} |",
        f"| **Low** | {summary.get('low', 0)} |",
        f"| **Total** | {summary.get('total', 0)} |",
        "",
        "## Top Findings",
        "",
    ]
    if top_findings:
        lines += ["| Severity | Rule | Location | Detail |", "| :--- | :--- | :--- | :--- |"]
        for f in top_findings:
            loc = f"{f.get('file', '')}:{f.get('line', '')}"
            lines.append(f"| `{f.get('severity', '').upper()}` | `{f.get('rule_id', '')}` | `{loc}` | {f.get('message', '')} |")
    else:
        lines.append("No static critical issues or hardcoded secrets detected in the scanned subset.")
    lines += [
        "",
        "## Immediate Remediation Checklist",
        "",
        "1. **Critical (`SEC_HARDCODED_SECRET`):** Rotate exposed keys immediately and move secrets to environment variables / secret managers.",
        "2. **High (`SEC_SHELL_EXEC`):** Replace dynamic shell strings (`sh -c`, `eval`) with structured argument arrays.",
        "3. **Medium/Low (`DEBT_*`):** Split oversized modules (>600 lines) and convert urgent `FIXME`/`HACK` comments into tracked tickets.",
        "",
        "## Want a Full Private-Repo Deep Audit Before Launch?",
        "",
        f"Get a **Deep Audit + Step-by-Step Remediation Plan** (private repos, priority email support) for **199 € one-time** — no subscription:",
        checkout_url,
        "",
        "— Sentinel-IA (`contacto@nexusaiholding.com`)",
    ]
    email_text = (
        f"Subject: Your Sentinel-IA Express Security Report ({score}/100) — {repo}\n\n"
        f"Hi,\n\n"
        f"We finished your free Express scan of {repo} ({files} files scanned).\n\n"
        f"Quick summary:\n"
        f"- Score: {score}/100\n"
        f"- Critical: {summary.get('critical', 0)} | High: {summary.get('high', 0)} | Medium: {summary.get('medium', 0)} | Low: {summary.get('low', 0)}\n\n"
        f"I attached the full report (report.md) with exact file locations and immediate remediation steps.\n\n"
        f"If you are shipping soon and want a private-repo Deep Audit with a step-by-step remediation plan + priority email support (199 EUR one-time, no subscription):\n"
        f"{checkout_url}\n\n"
        f"Best,\nSentinel-IA — https://sentinel.nexusaiholding.com/?lang=en\n"
    )
else:
    lines = [
        f"# Informe de Seguridad Express — Sentinel-IA",
        "",
        f"- **Repositorio:** `{repo}`",
        f"- **Preparado para:** `{email}`",
        f"- **Fecha:** {today}",
        f"- **Motor:** Sentinel-IA `debt-radar` (`{data.get('mode', 'builtin_offline')}`, cero telemetría)",
        f"- **Archivos analizados:** {files}",
        f"- **Puntuación de Seguridad y Deuda:** **{score}/100**",
        "",
        "## Resumen",
        "",
        "| Severidad | Cantidad |",
        "| :--- | :---: |",
        f"| **Critical** | {summary.get('critical', 0)} |",
        f"| **High** | {summary.get('high', 0)} |",
        f"| **Medium** | {summary.get('medium', 0)} |",
        f"| **Low** | {summary.get('low', 0)} |",
        f"| **Total** | {summary.get('total', 0)} |",
        "",
        "## Principales Hallazgos",
        "",
    ]
    if top_findings:
        lines += ["| Severidad | Regla | Ubicación | Detalle |", "| :--- | :--- | :--- | :--- |"]
        for f in top_findings:
            loc = f"{f.get('file', '')}:{f.get('line', '')}"
            lines.append(f"| `{f.get('severity', '').upper()}` | `{f.get('rule_id', '')}` | `{loc}` | {f.get('message', '')} |")
    else:
        lines.append("No se han detectado secretos expuestos ni fallos críticos estáticos en el subconjunto analizado.")
    lines += [
        "",
        "## Checklist Inmediato de Remediación",
        "",
        "1. **Critical (`SEC_HARDCODED_SECRET`):** rota cualquier clave expuesta de inmediato y muévela a variables de entorno o gestor de secretos.",
        "2. **High (`SEC_SHELL_EXEC`):** sustituye ejecuciones dinámicas (`sh -c`, `eval`) por arrays de argumentos estructurados.",
        "3. **Medium/Low (`DEBT_*`):** divide archivos grandes (>600 líneas) y convierte `FIXME`/`HACK` críticos en tareas rastreadas.",
        "",
        "## ¿Vas a lanzar pronto? Auditoría Profunda (199 € pago único)",
        "",
        "Incluye análisis de **repositorios privados**, **plan de remediación paso a paso** y **soporte prioritario por email** sin suscripción:",
        checkout_url,
        "",
        "— Sentinel-IA (`contacto@nexusaiholding.com`)",
    ]
    email_text = (
        f"Asunto: Tu Informe de Seguridad Express Sentinel-IA ({score}/100) — {repo}\n\n"
        f"Hola,\n\n"
        f"Ya tenemos el resultado del Escaneo Express gratuito de {repo} ({files} archivos analizados).\n\n"
        f"Resumen rápido:\n"
        f"- Puntuación: {score}/100\n"
        f"- Critical: {summary.get('critical', 0)} | High: {summary.get('high', 0)} | Medium: {summary.get('medium', 0)} | Low: {summary.get('low', 0)}\n\n"
        f"Te adjunto el informe completo (report.md) con ubicaciones exactas y los pasos inmediatos para parchearlo.\n\n"
        f"Si vais a lanzar pronto y queréis una Auditoría Profunda de repos privados con plan de remediación paso a paso + soporte prioritario (199 EUR pago único, sin suscripción):\n"
        f"{checkout_url}\n\n"
        f"Un saludo,\nSentinel-IA — https://sentinel.nexusaiholding.com/\n"
    )

open(report_path, "w").write("\n".join(lines) + "\n")
open(email_path, "w").write(email_text)
print(f"REPORT_READY score={score}/100 files={files} critical={summary.get('critical', 0)} high={summary.get('high', 0)} medium={summary.get('medium', 0)} low={summary.get('low', 0)}")
print(f"REPORT_MD={report_path}")
print(f"EMAIL_TXT={email_path}")
print(f"SCAN_JSON={scan_path}")
PY
