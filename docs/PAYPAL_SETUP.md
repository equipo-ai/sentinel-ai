# Configuración Segura de PayPal — Sentinel-IA

Esta guía documenta la pasarela híbrida **fail-closed** de Sentinel-IA en `https://sentinel.nexusaiholding.com`.

## 1. Arquitectura y Garantías de Seguridad

- **Cero dependencias externas en Go** (`cmd/lead-server`, `cmd/license-tool`).
- **Precios inmutables en servidor** (`enterprise-solo`: `149.00 EUR`, `enterprise-team`: `490.00 EUR`): nunca se confía en importes enviados desde el navegador.
- **Doble verificación de cobro real (`verifyAuthoritativeCapture`)**: antes de emitir cualquier licencia Ed25519, el servidor consulta directamente `GET /v2/payments/captures/{capture_id}` y exige:
  1. `status == "COMPLETED"`.
  2. Sin `status_details.reason` (`ECHECK`, `PENDING_REVIEW`, `UNILATERAL`, etc.).
  3. `final_capture` no es `false`.
  4. `custom_id` con prefijo de proyecto exacto (`sentinel-ia:<sku>`).
  5. Moneda (`EUR`) e importe normalizado a 2 decimales idénticos al catálogo.
  6. `merchant_id` coincidente (si se configura `PAYPAL_MERCHANT_ID`).
- **Verificación criptográfica de Webhooks**: `POST /api/paypal/webhook` exige las 5 cabeceras PayPal y valida la firma con `POST /v1/notifications/verify-webhook-signature` antes de procesar el evento.
- **Enrutamiento Multi-Proyecto por `custom_id`**: si llega un pago cuyo `custom_id` pertenece a otro proyecto (por ejemplo `acme-portal:pro`), se registra como `ROUTED_OTHER_PROJECT` y se alerta a `contacto@nexusaiholding.com` sin emitir licencias de Sentinel-IA.
- **Idempotencia**: los registros se guardan en `/var/lib/sentinel-leads/orders.jsonl` (`0600`) para evitar emisiones o correos duplicados ante reintentos de PayPal o recargas de `/gracias.html`.

## 2. Variables de Entorno (`/etc/sentinel-lead-server/env`, permisos `0600`)

```ini
PUBLIC_BASE_URL=https://sentinel.nexusaiholding.com
ORDERS_FILE=/var/lib/sentinel-leads/orders.jsonl

# Empieza en sandbox; cambia a live solo tras probar un pago completo.
PAYPAL_MODE=sandbox
PAYPAL_CLIENT_ID=<TU_CLIENT_ID>
PAYPAL_CLIENT_SECRET=<TU_CLIENT_SECRET>
PAYPAL_WEBHOOK_ID=<TU_WEBHOOK_ID>
PAYPAL_MERCHANT_ID=<OPCIONAL_MERCHANT_ID>

# Opcional: fallback a PayPal Payment Links (cuando aún no hay API keys activas)
PAYPAL_PAYMENT_LINK_SOLO=<https://www.paypal.com/ncp/payment/...>
PAYPAL_PAYMENT_LINK_TEAM=<https://www.paypal.com/ncp/payment/...>

# Clave privada Ed25519 (generada fuera de git con sentinel-license-tool keygen)
SENTINEL_LICENSE_PRIVKEY_FILE=/etc/sentinel-lead-server/license_ed25519.key
```

> Nunca subas claves privadas, `PAYPAL_CLIENT_SECRET` ni `RESEND_API_KEY` a git.

## 3. Webhook en PayPal Developer

1. Crea una app REST en [PayPal Developer](https://developer.paypal.com/dashboard/applications).
2. Añade el Webhook:
   - **URL:** `https://sentinel.nexusaiholding.com/api/paypal/webhook`
   - **Eventos recomendados:**
     - `PAYMENT.CAPTURE.COMPLETED`
     - `PAYMENT.CAPTURE.PENDING`
     - `PAYMENT.CAPTURE.DENIED`
     - `PAYMENT.CAPTURE.REFUNDED`
     - `PAYMENT.CAPTURE.REVERSED`
     - `CUSTOMER.DISPUTE.CREATED`
3. Copia `Client ID`, `Secret` y `Webhook ID` en `/etc/sentinel-lead-server/env` y reinicia:
   ```bash
   sudo systemctl restart sentinel-lead-server
   ```

## 4. Transición Sandbox → Live

1. Haz una compra de prueba completa en **Sandbox** (`149.00 EUR`) y comprueba que recibes la licencia Ed25519 por email.
2. Verifica la licencia con `sentinel-license-tool`:
   ```bash
   sentinel-license-tool verify --pub /etc/sentinel-lead-server/license_ed25519.pub --token "<TOKEN>"
   ```
3. Cambia `PAYPAL_MODE=live`, actualiza `PAYPAL_CLIENT_ID`, `PAYPAL_CLIENT_SECRET` y `PAYPAL_WEBHOOK_ID` con los valores de **Live**, y reinicia `sentinel-lead-server`.

## 5. Emisión Manual de Licencia (ej. White Label o Factura)

```bash
sentinel-license-tool issue \
  --priv /etc/sentinel-lead-server/license_ed25519.key \
  --customer "Acme Security S.L." \
  --edition white_label \
  --seats 15 \
  --days 365 \
  --features "commercial_use,enterprise_plans,offline_ed25519,white_label,priority_support_sla"
```
