# Empaquetado, Firma y Notarización para macOS

Sentinel-IA incluye scripts reproducibles para empaquetar los binarios `sentinel-policy` (Rust) y `sentinel` (Go) dentro del bundle nativo `Sentinel-IA.app` de Tauri v2, firmarlos **de dentro hacia fuera (*inside-out*)** con **Hardened Runtime** y generar un `.dmg` listo para distribución.

---

## 1. Entitlements Mínimos (`ui/src-tauri/Entitlements.plist`)

Solo se conceden dos permisos explícitos de Hardened Runtime:
- `com.apple.security.network.client`: conexión con Ollama local y APIs autorizadas.
- `com.apple.security.files.user-selected.read-write`: acceso a la carpeta *User Garden* elegida por el usuario.

No se habilitan flags inseguros (`disable-library-validation` ni `allow-unsigned-executable-memory`).

---

## 2. Resolución Autónoma de Binarios dentro del `.app`

El puente Rust de Tauri ([`ui/src-tauri/src/lib.rs`](../ui/src-tauri/src/lib.rs)) detecta automáticamente `Contents/Resources/bin/sentinel` y exporta `SENTINEL_POLICY_BIN` apuntando a `Contents/Resources/bin/sentinel-policy`. Esto permite distribuir la app como bundle independiente en macOS sin depender del repositorio fuente.

---

## 3. Empaquetado Local (*Ad-Hoc*) para Pruebas en tu MacBook Air M2

```bash
# 1. Compilar binarios núcleo + bundle Tauri
make build
cd ui && npm install && npm run tauri build && cd ..

# 2. Embeber binarios, firmar ad-hoc, verificar y generar DMG
make package-macos-adhoc
```

El instalador se genera en `dist/macos/Sentinel-IA-macos.dmg`.

---

## 4. Firma con Developer ID y Notarización (Distribución Pública)

### Paso A — Guardar credenciales en el Llavero de macOS (una sola vez)
```bash
APPLE_ID="tu@email.com" \
APPLE_TEAM_ID="TEAMID1234" \
APPLE_APP_PASSWORD="xxxx-xxxx-xxxx-xxxx" \
./scripts/macos/notarize_setup.sh sentinel-notary
```

### Paso B — Firmar, crear `.dmg`, notarizar y hacer *staple*
```bash
APPLE_SIGNING_IDENTITY="Developer ID Application: Tu Nombre (TEAMID1234)" \
APPLE_NOTARY_PROFILE="sentinel-notary" \
make package-macos-release
```

### Verificación manual con Gatekeeper
```bash
codesign --verify --deep --strict --verbose=2 ui/src-tauri/target/release/bundle/macos/Sentinel-IA.app
spctl --assess --type open --context context:primary-signature --verbose=2 dist/macos/Sentinel-IA-macos.dmg
```
