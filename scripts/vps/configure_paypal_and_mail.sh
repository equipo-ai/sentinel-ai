#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="${SENTINEL_ENV_FILE:-/etc/sentinel-lead-server/env}"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Ejecuta este script con sudo/root en el VPS." >&2
  exit 1
fi

mkdir -p "$(dirname "$ENV_FILE")"
touch "$ENV_FILE"
chmod 0600 "$ENV_FILE"

set_env() {
  local key="$1"
  local val="$2"
  if [[ -z "$val" ]]; then
    return
  fi
  if grep -qE "^${key}=" "$ENV_FILE"; then
    sed -i "s|^${key}=.*|${key}=${val}|" "$ENV_FILE"
  else
    printf "%s=%s\n" "$key" "$val" >> "$ENV_FILE"
  fi
}

echo "=== Configuración segura PayPal + Hostinger Agentic Mail (Sentinel-IA) ==="
echo "Deja en blanco cualquier campo que no quieras modificar."

read -r -p "PAYPAL_MODE (sandbox/live) [actual sin cambiar]: " pp_mode
read -r -p "PAYPAL_CLIENT_ID: " pp_cid
read -r -s -p "PAYPAL_CLIENT_SECRET (oculto): " pp_csec
echo ""
read -r -p "PAYPAL_WEBHOOK_ID: " pp_whid
read -r -p "PAYPAL_MERCHANT_ID (opcional): " pp_merch

read -r -s -p "HOSTINGER_MAIL_API_TOKEN (oculto): " hm_tok
echo ""
read -r -p "HOSTINGER_MAIL_MAILBOX_ID: " hm_mbid
read -r -s -p "HOSTINGER_MAIL_WEBHOOK_SECRET (oculto): " hm_whsec
echo ""
read -r -s -p "OPENROUTER_API_KEY (opcional, oculto): " or_key
echo ""

set_env "PAYPAL_MODE" "$pp_mode"
set_env "PAYPAL_CLIENT_ID" "$pp_cid"
set_env "PAYPAL_CLIENT_SECRET" "$pp_csec"
set_env "PAYPAL_WEBHOOK_ID" "$pp_whid"
set_env "PAYPAL_MERCHANT_ID" "$pp_merch"
set_env "HOSTINGER_MAIL_API_TOKEN" "$hm_tok"
set_env "HOSTINGER_MAIL_MAILBOX_ID" "$hm_mbid"
set_env "HOSTINGER_MAIL_WEBHOOK_SECRET" "$hm_whsec"
set_env "OPENROUTER_API_KEY" "$or_key"

chmod 0600 "$ENV_FILE"
systemctl restart sentinel-lead-server
sleep 1
systemctl is-active sentinel-lead-server
echo "Configuración actualizada y servicio reiniciado."
