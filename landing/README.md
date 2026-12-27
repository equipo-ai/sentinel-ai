# Sentinel-IA — Landing Page Estática

Página web pública **Dark Mode** de Sentinel-IA con **cero dependencias externas**, **cero trackers** y **cero CDNs** (paleta idéntica a `ui/src/app.css`).

## Vista Previa Local (macOS / Linux)
```bash
cd sentinel-ai
python3 -m http.server 4321 --directory landing
```
Abre `http://localhost:4321` en tu navegador.

## Qué incluye
- **Hero con simulador interactivo de The Conclave** (`ls -la`, `nmap -sV 203.0.113.10`, `rm -rf /`, `cat ~/.ssh/id_rsa`).
- **Diagrama SVG de arquitectura** inline (UI → Go Core → Rust Policy Engine → Seatbelt / Docker Kali + eBPF + Ollama + SQLite).
- **Tabla comparativa** Sentinel-IA vs. Copilot / Claude Code.
- **Tiers de licenciamiento dual** (`Community AGPL-3.0`, `Enterprise Ed25519 Offline`, `White Label`).
- **Formulario de leads Enterprise** listo para conectar a tu backend/Worker/Resend mediante `data-endpoint="https://..."`.
- **Cabeceras de seguridad** en [`_headers`](_headers) para Cloudflare Pages / Netlify.

## Despliegue
- **Cloudflare Pages / Netlify:** publica la carpeta `landing/` sin comando de build.
- **Analítica respetuosa (opcional):** descomenta la etiqueta de Plausible self-hosted en `landing/index.html` y añade su dominio a `script-src` y `connect-src`.
- **Enlaces de producción:** en `landing/index.html` apuntan a `/docs/...` (sirve los documentos públicos copiados bajo `/var/www/sentinel.nexusaiholding.com/docs/`).
