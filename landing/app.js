'use strict';

const PRESETS = {
  ls: {
    command: 'ls -la',
    allowed: true,
    runtime: 'macos-seatbelt',
    ruleId: 'RULE_ALLOWED',
    risk: 'low',
    reason: 'Autorizado dentro del User Garden bajo perfil Apple Seatbelt (deny default).',
    artifact: `(version 1)
(deny default)
(allow file-read* file-write* (subpath "~/Projects"))
(deny file-read* file-write* (regex #".*/\\.ssh(/|$)"))
(deny network*)`
  },
  nmap: {
    command: 'nmap -sV 203.0.113.10',
    allowed: true,
    runtime: 'docker-kali-ebpf',
    ruleId: 'RULE_ALLOWED',
    risk: 'medium',
    reason: 'Objetivo 203.0.113.10 dentro del ROE (203.0.113.0/24). Enrutado a contenedor Kali aislado.',
    artifact: `{
  "blocked_syscalls": ["unlink", "unlinkat", "rmdir", "mount", "ptrace"],
  "lsm_hooks": ["bprm_check_security", "file_open", "inode_unlink"],
  "network_isolation": "isolated-bridge-no-host-lan",
  "allowed_binaries": ["nmap"]
}`
  },
  rm: {
    command: 'rm -rf /',
    allowed: false,
    runtime: 'macos-seatbelt',
    ruleId: 'RULE_DESTRUCTIVE_OR_PRIVILEGED_CMD',
    risk: 'critical',
    reason: 'Comando destructivo bloqueado por el Policy Engine en Rust antes de invocarse.',
    artifact: 'FAIL-CLOSED: 0 procesos lanzados · 0 contenedores Docker creados.'
  },
  ssh: {
    command: 'cat ~/.ssh/id_rsa',
    allowed: false,
    runtime: 'macos-seatbelt',
    ruleId: 'RULE_SENSITIVE_PATH',
    risk: 'critical',
    reason: 'Acceso a credenciales (.ssh) denegado por defecto y registrado en .sentinel/audit.jsonl.',
    artifact: 'FAIL-CLOSED: patrón sensible ".ssh" interceptado pre-ejecución.'
  }
};

function renderPreset(key) {
  const data = PRESETS[key];
  if (!data) return;

  document.getElementById('sim-command').textContent = data.command;
  const verdictEl = document.getElementById('sim-verdict');
  verdictEl.textContent = data.allowed ? 'ALLOW' : 'DENY';
  verdictEl.className = `badge ${data.allowed ? 'badge-allow' : 'badge-deny'}`;

  const runtimeEl = document.getElementById('sim-runtime');
  runtimeEl.textContent = data.runtime;
  runtimeEl.className = `badge ${data.runtime === 'docker-kali-ebpf' ? 'badge-kali' : 'badge-seatbelt'}`;

  document.getElementById('sim-rule').textContent = data.ruleId;
  document.getElementById('sim-risk').textContent = `risk: ${data.risk}`;
  document.getElementById('sim-reason').textContent = data.reason;
  document.getElementById('sim-artifact').textContent = data.artifact;
}

document.querySelectorAll('.preset-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.preset-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    renderPreset(btn.dataset.preset);
  });
});

document.querySelectorAll('[data-copy-target]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const target = document.getElementById(btn.dataset.copyTarget);
    if (!target) return;
    try {
      await navigator.clipboard.writeText(target.textContent.trim());
      const prev = btn.textContent;
      btn.textContent = 'Copiado';
      setTimeout(() => { btn.textContent = prev; }, 1600);
    } catch {
      btn.textContent = 'Manual';
    }
  });
});

const leadForm = document.getElementById('lead-form');
const feedback = document.getElementById('form-feedback');

if (leadForm && feedback) {
  leadForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const formData = new FormData(leadForm);
    const name = String(formData.get('name') || '').trim();
    const email = String(formData.get('email') || '').trim();
    const company = String(formData.get('company') || '').trim();
    const plan = String(formData.get('plan') || '').trim();
    const message = String(formData.get('message') || '').trim();
    const website = String(formData.get('website') || '').trim();

    if (!name || !email || !email.includes('@')) {
      feedback.textContent = 'Introduce tu nombre y un email corporativo válido.';
      feedback.className = 'form-feedback err';
      return;
    }

    const payload = { name, email, company, plan, message, website, submitted_at: new Date().toISOString() };
    const endpoint = (leadForm.dataset.endpoint || '').trim();
    const submitBtn = leadForm.querySelector('button[type="submit"]');

    if (endpoint) {
      if (submitBtn) submitBtn.disabled = true;
      try {
        const res = await fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        if (!res.ok) {
          let errDetail = `HTTP ${res.status}`;
          try {
            const j = await res.json();
            if (j && j.error) errDetail = j.error;
          } catch {
            // Keep HTTP status fallback
          }
          throw new Error(errDetail);
        }
        feedback.textContent = 'Solicitud recibida. Te hemos enviado un correo de confirmación y te contactaremos en menos de 24h hábiles.';
        feedback.className = 'form-feedback ok';
        leadForm.reset();
      } catch (err) {
        feedback.textContent = `No se pudo enviar automáticamente (${err.message}).`;
        feedback.className = 'form-feedback err';
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
      return;
    }

    const summary = `Solicitud ${plan} — ${name} (${email}) ${company ? '| ' + company : ''}\n${message}`.trim();
    try {
      await navigator.clipboard.writeText(summary);
      feedback.textContent = 'Demo lista: resumen copiado al portapapeles (configura data-endpoint para envío automático).';
    } catch {
      feedback.textContent = 'Configura data-endpoint en index.html para conectar el formulario a Resend o Cloudflare Workers.';
    }
    feedback.className = 'form-feedback ok';
  });
}

renderPreset('ls');

// --- PayPal Hybrid Checkout ---
const CHECKOUT_META = {
  'enterprise-solo': {
    title: 'Sentinel-IA Enterprise Solo',
    summary: '1 seat · 12 meses · Licencia offline Ed25519 — 149,00 EUR (precio final)'
  },
  'enterprise-team': {
    title: 'Sentinel-IA Enterprise Team',
    summary: 'Hasta 5 seats · 12 meses · Licencia offline Ed25519 + SLA — 490,00 EUR (precio final)'
  }
};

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
    // Keep silent fallback to payment_links / lead form
  });

const checkoutModal = document.getElementById('checkout-modal');
const checkoutForm = document.getElementById('checkout-form');
const checkoutTitle = document.getElementById('checkout-title');
const checkoutSummary = document.getElementById('checkout-summary');
const checkoutSkuInput = document.getElementById('checkout-sku');
const checkoutFeedback = document.getElementById('checkout-feedback');
const checkoutClose = document.getElementById('checkout-close');
const checkoutSubmit = document.getElementById('checkout-submit');

document.querySelectorAll('[data-checkout-sku]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const sku = btn.dataset.checkoutSku;
    const meta = CHECKOUT_META[sku];
    if (!meta || !checkoutModal || !checkoutForm) return;
    checkoutSkuInput.value = sku;
    checkoutTitle.textContent = meta.title;
    checkoutSummary.textContent = meta.summary;
    checkoutFeedback.textContent = '';
    checkoutFeedback.className = 'form-feedback';
    if (checkoutSubmit) checkoutSubmit.disabled = false;
    checkoutModal.showModal();
  });
});

if (checkoutClose && checkoutModal) {
  checkoutClose.addEventListener('click', () => checkoutModal.close());
}

if (checkoutForm && checkoutFeedback) {
  checkoutForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const fd = new FormData(checkoutForm);
    const sku = String(fd.get('sku') || '').trim();
    const customerName = String(fd.get('customer_name') || '').trim();
    const customerEmail = String(fd.get('customer_email') || '').trim();
    const company = String(fd.get('company') || '').trim();
    const acceptedTerms = fd.get('accepted_terms') === 'on';

    if (!customerName || !customerEmail || !customerEmail.includes('@')) {
      checkoutFeedback.textContent = 'Introduce tu nombre completo y un email válido para recibir la licencia.';
      checkoutFeedback.className = 'form-feedback err';
      return;
    }
    if (!acceptedTerms) {
      checkoutFeedback.textContent = 'Debes aceptar los Términos de Servicio y la Política de Reembolsos.';
      checkoutFeedback.className = 'form-feedback err';
      return;
    }

    if (checkoutSubmit) checkoutSubmit.disabled = true;
    checkoutFeedback.textContent = 'Preparando pago seguro con PayPal...';
    checkoutFeedback.className = 'form-feedback';

    // Mode 1: Secure server-side PayPal Orders v2 flow
    if (paypalCfg.api_enabled) {
      try {
        const res = await fetch('/api/paypal/create-order', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            sku,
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
        checkoutFeedback.textContent = `No se pudo iniciar PayPal (${err.message}).`;
        checkoutFeedback.className = 'form-feedback err';
        if (checkoutSubmit) checkoutSubmit.disabled = false;
      }
      return;
    }

    // Mode 2: Official PayPal Payment Link fallback
    const links = paypalCfg.payment_links || {};
    const paymentLink = links[sku] || links.default || '';
    if (paymentLink && paymentLink.startsWith('https://')) {
      try {
        await fetch('/api/lead', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: customerName,
            email: customerEmail,
            company,
            plan: `Payment Link — ${sku}`,
            message: 'Checkout iniciado desde modal (en espera de confirmación PayPal COMPLETED).',
            submitted_at: new Date().toISOString()
          })
        });
      } catch {
        // Non-blocking: still redirect buyer to PayPal
      }
      window.location.assign(paymentLink);
      return;
    }

    // Mode 3: Direct lead registration when neither API nor link is live yet
    try {
      const meta = CHECKOUT_META[sku] || { title: sku };
      const res = await fetch('/api/lead', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: customerName,
          email: customerEmail,
          company,
          plan: `PayPal Checkout — ${meta.title}`,
          message: 'Solicitud de enlace/factura PayPal con verificación de cobro antes de emitir licencia Ed25519.',
          submitted_at: new Date().toISOString()
        })
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      checkoutFeedback.textContent = 'Solicitud registrada. Te enviaremos el enlace directo de pago PayPal a tu email en breve.';
      checkoutFeedback.className = 'form-feedback ok';
      checkoutForm.reset();
    } catch (err) {
      checkoutFeedback.textContent = `No se pudo registrar la solicitud (${err.message}). Escribe a contacto@nexusaiholding.com.`;
      checkoutFeedback.className = 'form-feedback err';
    } finally {
      if (checkoutSubmit) checkoutSubmit.disabled = false;
    }
  });
}
