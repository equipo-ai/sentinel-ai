# Sentinel-IA — Integración con Zed

Tareas listas para usar en **Zed Editor** sin necesidad de plugins adicionales.

## Instalación
Copia `editors/zed/tasks.json` en la raíz del workspace como `.zed/tasks.json` (o añade las entradas a `~/.config/zed/tasks.json`):

```bash
mkdir -p .zed
cp editors/zed/tasks.json .zed/tasks.json
```

Abre la paleta de tareas en Zed (`cmd-shift-p` → `task: spawn`) para lanzar:
- `Sentinel-IA: Doctor`
- `Sentinel-IA: Demo (Phases 1-4)`
- `Sentinel-IA: Audit Selected Text`
- `Sentinel-IA: Audit Logs (Last 25)`
- `Sentinel-IA: Memory Search (Selected Text)`
- `Sentinel-IA: Kali Up` / `Kali Down`

> **Nota:** Cambia `--target 203.0.113.0/24` al alcance autorizado en tu `ROE.md` antes de evaluar objetivos reales.
