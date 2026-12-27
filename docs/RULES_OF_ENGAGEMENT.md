# Manual de Ética y Reglas de Compromiso (*Rules of Engagement*)

**Sentinel-IA** incorpora controles técnicos de seguridad por defecto, pero **ningún control técnico sustituye la autorización legal escrita**. Este manual establece los principios éticos, los límites técnicos que aplica la plataforma y una plantilla operativa para auditorías reales.

---

## 1. Principios de Uso Ético y Legal

1. **Autorización escrita previa:** No ejecutes escaneos, enumeración ni pruebas sobre ningún sistema, IP, dominio o red sin permiso escrito explícito de su propietario.
2. **Alcance explícito (*Scope*):** Todo objetivo debe declararse de forma exacta o mediante CIDR en `--target` (CLI) o en el panel **ROE Scope** (UI). Fuera de ese alcance, la política por defecto es **DENY**.
3. **Mínimo impacto / no destructivo:** Las acciones destructivas o privilegiadas (`rm`, `unlink`, `dd`, `mkfs`, `sudo`, etc.) están bloqueadas por defecto a nivel de política antes de invocarse.
4. **Aislamiento del operador y sus credenciales:** Nunca montes `$HOME`, `/`, `/etc` ni directorios con claves (`.ssh`, `.aws`, `.gnupg`) en contenedores Kali. Trabaja siempre dentro de un **User Garden** dedicado (ej. `~/Projects/<auditoria>`).
5. **Trazabilidad y responsabilidad:** Conserva el registro `.sentinel/audit.jsonl` durante toda la auditoría como evidencia de las acciones propuestas, autorizadas y bloqueadas.

---

## 2. Mapeo de Controles Técnicos en Sentinel-IA

| Principio ROE | Control Técnico | Regla / Mecanismo |
|---------------|-----------------|-------------------|
| Sin acciones destructivas ni escalada | Bloqueo de binarios destructivos y wrappers shell peligrosos | `RULE_DESTRUCTIVE_OR_PRIVILEGED_CMD` |
| Protección de secretos y sistema | Bloqueo de `.ssh`, `.gnupg`, `.aws`, `.kube`, `Keychains`, `/etc/shadow`, `/etc/sudoers`, `/System`, etc. | `RULE_SENSITIVE_PATH` |
| Solo herramientas aprobadas | Allowlist por sistema operativo (`macos` vs `linux`) | `RULE_TOOL_NOT_ALLOWLISTED` |
| Escritura confinada al proyecto | Perímetro *User Garden* con normalización de `..` + Seatbelt `.sb` | `RULE_USER_GARDEN_VIOLATION` |
| Sin auto-escaneo accidental | Bloqueo de `localhost`, `127.0.0.0/8`, `::1`, `0.0.0.0`, `169.254.0.0/16` e IPs locales detectadas vía `net.Interfaces()` | `RULE_ANTI_SELF_SCAN` |
| Respeto estricto al alcance | Validación exacta/CIDR contra `allowed_targets` antes de ejecutar | `RULE_TARGET_OUT_OF_SCOPE` |
| Aislamiento en pruebas ofensivas | Contenedor Kali sin privilegios, `CapDrop: ALL`, `no-new-privileges`, `sentinel-net` (`enable_icc=false`, `--internal` opcional), solo `/workspace` | `internal/runtime/docker_kali.go` |
| Auditoría previa obligatoria | Evaluación en Rust *fail-closed* antes de crear contenedores o ejecutar procesos | `The Conclave` + `.sentinel/audit.jsonl` |

---

## 3. Usos Estrictamente Prohibidos

Está prohibido utilizar Sentinel-IA para:
- Escanear, acceder o interferir con infraestructuras sin autorización escrita (incluidas redes de terceros, Wi-Fi ajenas o servicios en la nube no declarados en el ROE).
- Realizar ataques de denegación de servicio (DoS/DDoS), exfiltración de datos personales o persistencia maliciosa.
- Deshabilitar o eludir deliberadamente los controles de `sentinel-policy`, el aislamiento Seatbelt o las restricciones de red de `sentinel-net` sobre activos de producción sin acuerdo explícito.
- Tratar salidas de modelos LLM (Ollama) como instrucciones confiables sin revisión humana y de **The Conclave**.

---

## 4. Checklist Operativo

### Antes de la auditoría (Pre-Engagement)
- [ ] Autorización escrita firmada con fecha de inicio, fin y contacto de emergencia.
- [ ] Lista exacta de IPs/CIDRs/dominios en alcance y activos explícitamente **excluidos**.
- [ ] Carpeta *User Garden* exclusiva creada para el encargo (ej. `~/Projects/auditoria-acme`).
- [ ] `./bin/sentinel doctor` ejecutado y verificado.
- [ ] Red Kali confirmada (`--internal` si el laboratorio no debe tener salida a internet).
- [ ] Archivo de auditoría separado por proyecto (`--audit-log ~/Projects/auditoria-acme/audit.jsonl`).

### Después de la auditoría (Post-Engagement)
- [ ] Contenedor Kali destruido con `./bin/sentinel kali down`.
- [ ] Log `.sentinel/audit.jsonl` y notas de `.sentinel/memory.db` resguardados de forma cifrada según el acuerdo de confidencialidad (NDA).
- [ ] Datos sensibles eliminados siguiendo la política de retención del cliente.

---

## 5. Plantilla de Rules of Engagement (ROE)

Copia esta plantilla en `~/Projects/<proyecto>/ROE.md` antes de iniciar una evaluación autorizada:

```markdown
# Rules of Engagement — [Nombre del Proyecto / Cliente]

- **Cliente / Propietario:** [Organización]
- **Auditor / Equipo:** [Nombre(s)]
- **Ventana de pruebas:** [YYYY-MM-DD HH:MM TZ] a [YYYY-MM-DD HH:MM TZ]
- **Contacto de emergencia (24/7):** [Nombre · Teléfono · Email]

## Alcance Autorizado (`--target`)
- `203.0.113.0/24` — Entorno de staging
- `staging.ejemplo.local` — Aplicación web

## Activos Excluidos (Fuera de Alcance)
- Producción (`198.51.100.0/24`)
- Proveedores SaaS de terceros y sistemas de pago

## Configuración de Sentinel-IA
- **User Garden (`--garden`):** `~/Projects/<proyecto>`
- **Runtime:** `docker-kali-ebpf` (`sentinel-net`, `--internal` [sí/no])
- **Audit Log:** `~/Projects/<proyecto>/audit.jsonl`
- **Memory DB:** `~/Projects/<proyecto>/memory.db`

## Acciones Permitidas / Restringidas
- **Permitidas:** reconocimiento pasivo/activo no destructivo, auditoría de servicios.
- **Prohibidas:** DoS, ingeniería social, modificación/borrado de datos reales.

## Aprobación
- Representante del cliente: ___________________ Fecha: __________
- Líder técnico de auditoría: __________________ Fecha: __________
```
