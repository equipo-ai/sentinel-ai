'use strict';

let paypalCfg = {
  api_enabled: false,
  mode: 'sandbox',
  currency: 'EUR',
  payment_links: {}
};

fetch('/api/paypal/config')
  .then((res) => (res.ok ? res.json() : null))
  .then((data) => {
    if (data && typeof data === 'object') {
      paypalCfg = Object.assign(paypalCfg, data);
    }
  })
  .catch(() => {
    // Silent fallback to lead capture endpoint
  });

// --- Express Free Repo Scan (2 fields: repo_url + email) ---
const expressForm = document.getElementById('express-scan-form');
const expressFeedback = document.getElementById('express-feedback');

if (expressForm && expressFeedback) {
  expressForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const fd = new FormData(expressForm);
    const repoUrl = String(fd.get('repo_url') || '').trim();
    const email = String(fd.get('email') || '').trim();
    const website = String(fd.get('website') || '').trim();

    if (!repoUrl || (!repoUrl.startsWith('https://') && !repoUrl.startsWith('http://'))) {
      expressFeedback.textContent = 'Introduce una URL válida que empiece por https:// (ej. https://github.com/tu-org/tu-repo).';
      expressFeedback.className = 'form-feedback err';
      return;
    }
    if (!email || !email.includes('@')) {
      expressFeedback.textContent = 'Introduce un email válido para enviarte el informe.';
      expressFeedback.className = 'form-feedback err';
      return;
    }

    const submitBtn = expressForm.querySelector('button[type="submit"]');
    if (submitBtn) submitBtn.disabled = true;
    expressFeedback.textContent = 'Poniendo tu repositorio en cola de análisis...';
    expressFeedback.className = 'form-feedback';

    try {
      const res = await fetch('/api/lead', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          repo_url: repoUrl,
          email,
          plan: 'Escaneo Express Gratuito',
          message: 'Lead magnet desde portada principal sentinel.nexusaiholding.com',
          website,
          submitted_at: new Date().toISOString()
        })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error((data && data.error) || `HTTP ${res.status}`);
      }
      expressFeedback.textContent = '¡Listo! Hemos enviado confirmación a tu email y arrancamos el escaneo de tu repo.';
      expressFeedback.className = 'form-feedback ok';
      expressForm.reset();
    } catch (err) {
      expressFeedback.textContent = `No se pudo enviar (${err.message}). Escribe a contacto@nexusaiholding.com.`;
      expressFeedback.className = 'form-feedback err';
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });
}

// --- Deep Audit 199 EUR PayPal Checkout Modal ---
const auditModal = document.getElementById('audit-checkout-modal');
const auditForm = document.getElementById('audit-checkout-form');
const auditClose = document.getElementById('audit-checkout-close');
const auditSubmit = document.getElementById('audit-checkout-submit');
const auditFeedback = document.getElementById('audit-checkout-feedback');

document.querySelectorAll('[data-checkout-sku="deep-audit-199"]').forEach((btn) => {
  btn.addEventListener('click', () => {
    if (!auditModal) return;
    auditFeedback.textContent = '';
    auditFeedback.className = 'form-feedback';
    if (auditSubmit) auditSubmit.disabled = false;
    auditModal.showModal();
  });
});

if (auditClose && auditModal) {
  auditClose.addEventListener('click', () => auditModal.close());
}

if (auditForm && auditFeedback) {
  auditForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const fd = new FormData(auditForm);
    const customerName = String(fd.get('customer_name') || '').trim();
    const customerEmail = String(fd.get('customer_email') || '').trim();
    const company = String(fd.get('company') || '').trim();
    const acceptedTerms = fd.get('accepted_terms') === 'on';

    if (!customerName || !customerEmail || !customerEmail.includes('@')) {
      auditFeedback.textContent = 'Introduce tu nombre completo y un email válido.';
      auditFeedback.className = 'form-feedback err';
      return;
    }
    if (!acceptedTerms) {
      auditFeedback.textContent = 'Debes aceptar los Términos de Servicio y la Política de Reembolsos.';
      auditFeedback.className = 'form-feedback err';
      return;
    }

    if (auditSubmit) auditSubmit.disabled = true;
    auditFeedback.textContent = 'Preparando pago seguro con PayPal...';
    auditFeedback.className = 'form-feedback';

    // Mode 1: Server-side PayPal Orders v2 flow
    if (paypalCfg.api_enabled) {
      try {
        const res = await fetch('/api/paypal/create-order', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            sku: 'deep-audit-199',
            customer_name: customerName,
            customer_email: customerEmail,
            company,
            accepted_terms: true
          })
        });
        const data = await res.json();
        if (!res.ok || !data || !data.approve_url) {
          throw new Error((data && data.error) || `HTTP ${res.status}`);
        }
        window.location.assign(data.approve_url);
      } catch (err) {
        auditFeedback.textContent = `No se pudo iniciar PayPal (${err.message}).`;
        auditFeedback.className = 'form-feedback err';
        if (auditSubmit) auditSubmit.disabled = false;
      }
      return;
    }

    // Mode 2: Official PayPal Payment Link for 199 EUR
    const links = paypalCfg.payment_links || {};
    const auditLink = links['deep-audit-199'] || '';
    if (auditLink && auditLink.startsWith('https://')) {
      try {
        await fetch('/api/lead', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: customerName,
            email: customerEmail,
            company,
            plan: 'Auditoría Profunda (199 €)',
            message: 'Checkout 199 € iniciado hacia PayPal Payment Link.',
            submitted_at: new Date().toISOString()
          })
        });
      } catch {
        // Non-blocking: still redirect to PayPal
      }
      window.location.assign(auditLink);
      return;
    }

    // Mode 3: Immediate lead registration while 199€ payment link is being finalized
    try {
      const res = await fetch('/api/lead', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: customerName,
          email: customerEmail,
          company,
          plan: 'Auditoría Profunda (199 €)',
          message: 'Solicitud prioritaria de Auditoría Profunda 199 € (pago único PayPal).',
          submitted_at: new Date().toISOString()
        })
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      auditFeedback.textContent = '¡Solicitud reservada! Te enviamos el enlace directo de pago (199 €) a tu correo en unos minutos.';
      auditFeedback.className = 'form-feedback ok';
      auditForm.reset();
    } catch (err) {
      auditFeedback.textContent = `No se pudo registrar (${err.message}). Escribe a contacto@nexusaiholding.com.`;
      auditFeedback.className = 'form-feedback err';
    } finally {
      if (auditSubmit) auditSubmit.disabled = false;
    }
  });
}

// --- SaaS Waitlist Modal ---
const waitlistBtn = document.getElementById('waitlist-btn');
const waitlistModal = document.getElementById('waitlist-modal');
const waitlistClose = document.getElementById('waitlist-close');
const waitlistForm = document.getElementById('waitlist-form');
const waitlistFeedback = document.getElementById('waitlist-feedback');

if (waitlistBtn && waitlistModal) {
  waitlistBtn.addEventListener('click', () => {
    waitlistFeedback.textContent = '';
    waitlistFeedback.className = 'form-feedback';
    waitlistModal.showModal();
  });
}
if (waitlistClose && waitlistModal) {
  waitlistClose.addEventListener('click', () => waitlistModal.close());
}
if (waitlistForm && waitlistFeedback) {
  waitlistForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const fd = new FormData(waitlistForm);
    const email = String(fd.get('email') || '').trim();
    const company = String(fd.get('company') || '').trim();
    if (!email || !email.includes('@')) {
      waitlistFeedback.textContent = 'Introduce un email válido.';
      waitlistFeedback.className = 'form-feedback err';
      return;
    }
    const name = email.split('@')[0].slice(0, 60) || 'Founder';
    try {
      const res = await fetch('/api/lead', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name,
          email,
          company,
          plan: 'Waitlist Monitorización Continua SaaS',
          message: 'Interés en alertas en tiempo real e integración CI/CD.',
          submitted_at: new Date().toISOString()
        })
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      waitlistFeedback.textContent = 'Apuntado. Te avisaremos antes del lanzamiento público.';
      waitlistFeedback.className = 'form-feedback ok';
      waitlistForm.reset();
    } catch (err) {
      waitlistFeedback.textContent = `No se pudo enviar (${err.message}).`;
      waitlistFeedback.className = 'form-feedback err';
    }
  });
}
