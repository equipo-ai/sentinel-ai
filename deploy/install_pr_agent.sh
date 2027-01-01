#!/usr/bin/env bash
set -euo pipefail

VERSION="${SENTINEL_PR_VERSION:-v1.1.0}"
REPO="equipo-ai/sentinel-ai"
BIN_NAME="sentinel-pr-agent-linux-amd64"
BASE_DL="https://github.com/${REPO}/releases/download/${VERSION}"
BASE_RAW="https://raw.githubusercontent.com/${REPO}/${VERSION}/deploy"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Ejecuta este instalador como root en el Browser Terminal de Hostinger." >&2
  exit 1
fi

TMPDIR_DL="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_DL"' EXIT

echo "[1/4] Descargando binario ${VERSION} y verificando SHA256..."
curl -fsSL "${BASE_DL}/${BIN_NAME}" -o "${TMPDIR_DL}/${BIN_NAME}"
curl -fsSL "${BASE_DL}/SHA256SUMS" -o "${TMPDIR_DL}/SHA256SUMS"
(cd "$TMPDIR_DL" && sha256sum -c SHA256SUMS)

echo "[2/4] Instalando binario y directorios seguros..."
install -m 0755 -o root -g root "${TMPDIR_DL}/${BIN_NAME}" /usr/local/bin/sentinel-pr-agent
mkdir -p /etc/sentinel-pr-agent /var/lib/sentinel-pr-agent
chmod 0700 /etc/sentinel-pr-agent /var/lib/sentinel-pr-agent

echo "[3/4] Instalando servicios systemd y asistente de configuración..."
curl -fsSL "${BASE_RAW}/sentinel-pr-agent.service" -o /etc/systemd/system/sentinel-pr-agent.service
curl -fsSL "${BASE_RAW}/sentinel-pr-radar.service" -o /etc/systemd/system/sentinel-pr-radar.service
curl -fsSL "${BASE_RAW}/sentinel-pr-radar.timer" -o /etc/systemd/system/sentinel-pr-radar.timer
curl -fsSL "${BASE_RAW}/sentinel-pr-configure.sh" -o /usr/local/bin/sentinel-pr-configure
chmod 0644 /etc/systemd/system/sentinel-pr-agent.service /etc/systemd/system/sentinel-pr-radar.service /etc/systemd/system/sentinel-pr-radar.timer
chmod 0755 /usr/local/bin/sentinel-pr-configure

echo "[4/4] Lanzando configuración interactiva segura (solo Telegram)..."
if [[ -t 0 ]]; then
  /usr/local/bin/sentinel-pr-configure
else
  /usr/local/bin/sentinel-pr-configure < /dev/tty
fi
