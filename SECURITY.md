# Política de Seguridad (`SECURITY.md`)

Sentinel-IA adopta un enfoque **Secure by Default** y **Fail-Closed**. Esta página documenta las versiones soportadas, cómo reportar vulnerabilidades y el modelo de amenazas de la plataforma.

---

## Versiones Soportadas

| Versión | Soporte de Seguridad |
|---------|----------------------|
| `0.1.x` | Activo |

---

## Divulgación Responsable de Vulnerabilidades

Si encuentras un fallo de seguridad en Sentinel-IA (por ejemplo, un bypass de `sentinel-policy`, un escape del *User Garden*, una fuga de `sh -c` en el puente Tauri o una configuración insegura en Docker/Kali):

1. **No abras un issue público** con exploits funcionales para fallos críticos.
2. Prepara un reporte privado para los mantenedores del repositorio (por ejemplo, vía **GitHub Security Advisories** cuando el repositorio se publique) incluyendo:
   - Componente afectado (`sentinel-policy`, `internal/security`, `internal/runtime`, `ui/src-tauri`, etc.).
   - Pasos mínimos reproducibles o prueba de concepto en un entorno de laboratorio.
   - Impacto esperado y, si es posible, propuesta de mitigación.
3. **Tiempos objetivo de respuesta:**
   - Acuse de recibo: ≤ 48 horas.
   - Evaluación inicial y clasificación de severidad: ≤ 5 días hábiles.
   - Publicación del parche y aviso de seguridad coordinado según severidad.

---

## Modelo de Amenazas y Garantías de Diseño

Sentinel-IA parte de la hipótesis de que **las propuestas de un agente o LLM local son entradas no confiables**.

### Controles Principales
1. **Motor de políticas Rust *Fail-Closed* (`security/rust-sandbox/`):**
   - Si una regla deniega la acción, la entrada es inválida o el kernel rechaza aplicar Seatbelt (`sandbox_apply`), el proceso aborta sin ejecutar fuera del sandbox.
2. **Validación Pre-Docker en The Conclave (`internal/security/conclave.go`):**
   - `ExecuteInKali` evalúa SIEMPRE la política en Rust antes de conectar con Docker. Las acciones denegadas producen `0` creaciones de contenedores.
3. **Puente Tauri sin Shell (`ui/src-tauri/src/lib.rs`):**
   - La UI tokeniza la entrada con `split_command_line` (soporta comillas y escapes) y ejecuta `bin/sentinel` con argumentos estructurados. Nunca invoca `sh -c`.
4. **Endurecimiento del Contenedor Kali (`internal/runtime/docker_kali.go`):**
   - `Privileged: false`, `SecurityOpt: ["no-new-privileges:true"]`, `CapDrop: ["ALL"]` (`NET_RAW` solo bajo flag explícito `--net-raw`).
   - Límite de memoria (`1 GiB`) y PIDs (`256`), cero puertos publicados en el host.
   - Red dedicada `sentinel-net` con `com.docker.network.bridge.enable_icc: "false"` y modo `--internal` opcional.
   - `ValidateProjectPath` rechaza montajes de `/`, `$HOME` completo, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `/etc`, `/private/etc`, `/System`, `/usr`, `/bin` y `/sbin`.
5. **Perfil Apple Seatbelt en macOS (`security/rust-sandbox/src/macos_seatbelt.rs`):**
   - `(version 1) (deny default)` con escritura restringida al *User Garden*, denegaciones explícitas sobre directorios de credenciales y `network-outbound` habilitado únicamente para herramientas de red autorizadas.
6. **CSP restrictiva en Tauri (`ui/src-tauri/tauri.conf.json`):**
   - `default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src ipc: http://ipc.localhost`.

---

## Límites Conocidos y No-Objetivos

- **Sandbox anidado en macOS:** Apple XNU prohíbe `sandbox_apply` dentro de otro proceso ya sandboxed (código de salida `71`). En ese escenario `sentinel-policy exec` falla cerrado de forma intencional.
- **Red `sentinel-net` con `Internal=false`:** Por defecto `sentinel-net` permite salida a internet para actualizaciones de Kali y pruebas autorizadas; usa `--internal` para aislamiento total sin salida.
- **eBPF en Linux vs macOS:** La sonda [`security/rust-sandbox/ebpf/sentinel_lsm.bpf.c`](security/rust-sandbox/ebpf/sentinel_lsm.bpf.c) requiere un kernel Linux con `CONFIG_BPF_LSM=y`. En macOS, el aislamiento efectivo a nivel de kernel lo provee Seatbelt (`sandbox-exec`).
- **Alcance de la búsqueda semántica local:** `LocalHashEmbedder` es determinista y offline; está diseñado para recuperación rápida de historial técnico (IPs, puertos, reglas, notas), no sustituye un modelo semántico avanzado si Ollama está apagado.
- **Autorización legal:** Sentinel-IA no puede verificar contractualmente si una IP declarada en `--target` pertenece realmente al cliente. Consulta [docs/RULES_OF_ENGAGEMENT.md](docs/RULES_OF_ENGAGEMENT.md).
