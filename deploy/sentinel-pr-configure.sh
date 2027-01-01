#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="${SENTINEL_PR_ENV_FILE:-/etc/sentinel-pr-agent/env}"
LEAD_ENV_FILE="${SENTINEL_LEAD_ENV_FILE:-/etc/sentinel-lead-server/env}"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Ejecuta este script como root en el VPS." >&2
  exit 1
fi

mkdir -p "$(dirname "$ENV_FILE")" /var/lib/sentinel-pr-agent
chmod 0700 "$(dirname "$ENV_FILE")" /var/lib/sentinel-pr-agent
touch "$ENV_FILE"
chmod 0600 "$ENV_FILE"

set_env() {
  local key="$1"
  local val="$2"
  if [[ -z "$val" ]]; then
    return
  fi
  if grep -qE "^${key}=" "$ENV_FILE"; then
    python3 - "$ENV_FILE" "$key" "$val" <<'PY'
import sys
path, key, val = sys.argv[1:4]
lines = open(path).read().splitlines()
out = [f"{key}={val}" if ln.startswith(key + "=") else ln for ln in lines]
open(path, "w").write("\n".join(out) + "\n")
PY
  else
    printf "%s=%s\n" "$key" "$val" >> "$ENV_FILE"
  fi
}

inherit_from_lead_env() {
  local key="$1"
  if [[ ! -f "$LEAD_ENV_FILE" ]]; then
    return
  fi
  local val
  val="$(grep -E "^${key}=" "$LEAD_ENV_FILE" | head -n 1 | cut -d= -f2- || true)"
  if [[ -n "$val" ]]; then
    set_env "$key" "$val"
  fi
}

# Inherit existing Resend / OpenRouter / public config silently (never printed)
for k in RESEND_API_KEY LEAD_FROM LEAD_REPLY_TO PUBLIC_BASE_URL OPENROUTER_API_KEY OPENROUTER_MODEL; do
  inherit_from_lead_env "$k"
done

echo "=== Configuración segura Sentinel PR & Sales Agent (solo Telegram) ==="
echo "Los valores secretos se introducen ocultos y se guardan en $ENV_FILE (0600)."

read -r -s -p "TELEGRAM_BOT_TOKEN (de @BotFather, oculto): " tg_tok
echo ""
read -r -p "TELEGRAM_CHAT_ID (número de @userinfobot): " tg_chat
read -r -p "PR_AUTO_REPLY_EMAIL (true/false) [true]: " auto_reply
auto_reply="${auto_reply:-true}"
read -r -p "PR_DAILY_LIMIT [5]: " daily_lim
daily_lim="${daily_lim:-5}"
read -r -s -p "GITHUB_TOKEN (opcional, solo lectura para más cuota API, oculto): " gh_tok
echo ""
read -r -p "OLLAMA_MODEL (opcional, ej. llama3.2): " ol_mod

set_env "TELEGRAM_BOT_TOKEN" "$tg_tok"
set_env "TELEGRAM_CHAT_ID" "$tg_chat"
set_env "PR_AUTO_REPLY_EMAIL" "$auto_reply"
set_env "PR_DAILY_LIMIT" "$daily_lim"
set_env "GITHUB_TOKEN" "$gh_tok"
set_env "OLLAMA_MODEL" "$ol_mod"
set_env "PR_STATE_DIR" "/var/lib/sentinel-pr-agent"
set_env "LEADS_FILE" "/var/lib/sentinel-leads/leads.jsonl"
set_env "ORDERS_FILE" "/var/lib/sentinel-leads/orders.jsonl"
set_env "MAIL_TRIAGE_FILE" "/var/lib/sentinel-leads/mail_triage.jsonl"

chmod 0600 "$ENV_FILE"
systemctl daemon-reload
systemctl enable --now sentinel-pr-agent.service sentinel-pr-radar.timer
systemctl restart sentinel-pr-agent.service
sleep 1
systemctl is-active sentinel-pr-agent.service sentinel-pr-radar.timer
echo "Listo. Revisa tu Telegram: deberías recibir el mensaje de inicio."
