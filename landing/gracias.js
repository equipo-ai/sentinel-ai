'use strict';

const badgeEl = document.getElementById('status-badge');
const titleEl = document.getElementById('status-title');
const msgEl = document.getElementById('status-message');
const detailsEl = document.getElementById('status-details');

function setStatus(badgeClass, badgeText, title, message, detailsText) {
  badgeEl.className = `badge ${badgeClass}`;
  badgeEl.textContent = badgeText;
  titleEl.textContent = title;
  msgEl.textContent = message;
  if (detailsText) {
    detailsEl.textContent = detailsText;
    detailsEl.classList.remove('is-hidden');
  } else {
    detailsEl.classList.add('is-hidden');
  }
}

async function confirmOrder() {
  const params = new URLSearchParams(window.location.search);
  const orderId = (params.get('token') || '').trim();

  if (!orderId) {
    setStatus(
      'badge-allow',
      'Recibido',
      'Gracias por tu compra en PayPal',
      'Hemos registrado tu retorno desde PayPal. Por seguridad, verificamos la liquidación real de fondos (estado COMPLETED sin retenciones) antes de enviar tu licencia offline Ed25519 por email. Si necesitas ayuda o factura con NIF/CIF, escribe a contacto@nexusaiholding.com.',
      ''
    );
    return;
  }

  try {
    const res = await fetch('/api/paypal/capture', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ order_id: orderId })
    });
    const data = await res.json();

    if (res.ok && data && data.status === 'FULFILLED') {
      const details = [
        `Plan: ${data.plan || ''}`,
        `License ID: ${data.license_id || ''}`,
        `Order ID: ${data.order_id || orderId}`,
        `Capture ID: ${data.capture_id || ''}`,
        data.buyer_email ? `Enviada a: ${data.buyer_email}` : '',
        '',
        'Instalación de tu licencia offline:',
        'mkdir -p ~/.sentinel && chmod 700 ~/.sentinel',
        '# Pega el token del email en ~/.sentinel/license.key con permisos 600'
      ].filter(Boolean).join('\n');

      setStatus(
        'badge-allow',
        'COMPLETED',
        'Pago verificado y licencia emitida',
        'Tu pago se ha liquidado correctamente en PayPal y hemos enviado tu token offline Ed25519 a tu correo electrónico.',
        details
      );
      return;
    }

    if (res.status === 202 && data && data.status === 'PENDING') {
      setStatus(
        'badge-seatbelt',
        'PENDING',
        'Pago pendiente de liquidación',
        data.message || 'PayPal aún no ha confirmado la liquidación final de los fondos. La licencia se emitirá automáticamente en cuanto pase a COMPLETED.',
        `Order ID: ${orderId}\nCapture ID: ${data.capture_id || 'pendiente'}`
      );
      return;
    }

    if (res.status === 202 && data && data.status === 'PAID_PENDING_MANUAL_KEY') {
      setStatus(
        'badge-allow',
        'VERIFICADO',
        'Pago verificado — entrega en curso',
        data.message || 'Tu cobro está confirmado en PayPal y nuestro equipo te enviará la licencia Ed25519 manualmente en breve.',
        `Order ID: ${orderId}\nCapture ID: ${data.capture_id || ''}`
      );
      return;
    }

    setStatus(
      'badge-deny',
      'REVISIÓN',
      'No se pudo confirmar automáticamente',
      (data && data.error) || 'Por seguridad no hemos emitido ninguna licencia automáticamente. Escribe a contacto@nexusaiholding.com indicando tu referencia.',
      `Order ID: ${orderId}`
    );
  } catch (err) {
    setStatus(
      'badge-deny',
      'ERROR DE RED',
      'No se pudo contactar con el verificador',
      `No pudimos completar la verificación automática (${err.message}). No se ha emitido ninguna licencia sin confirmar. Contacta con contacto@nexusaiholding.com.`,
      `Order ID: ${orderId}`
    );
  }
}

confirmOrder();
