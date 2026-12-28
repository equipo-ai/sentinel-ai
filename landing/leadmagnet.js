'use strict';

// --- Minimal zero-dependency ES / EN i18n ---
const I18N = {
  es: {
    page_title: 'Sentinel-IA — ¿Tu código es un riesgo para tu startup? Escaneo Express Gratis',
    nav_problem: 'Problema',
    nav_solution: 'Solución',
    nav_offer: 'Oferta',
    nav_faq: 'FAQ',
    nav_enterprise: 'Plataforma Enterprise',
    nav_cta: 'Escanear mi repo',
    hero_eyebrow: 'Oferta de hoy · Escaneo Express Gratuito en <5 min',
    hero_title: '¿Tu código es un <span class="accent-danger">riesgo</span> para tu startup?',
    hero_subtitle: 'Detectamos vulnerabilidades críticas, secretos expuestos y deuda técnica de alto impacto en tu repositorio en menos de 5 minutos. <strong>Sin compromiso. Sin riesgo.</strong>',
    hero_cta_primary: 'ESCANEAR MI REPO AHORA',
    hero_cta_secondary: 'Auditoría Profunda — 199 €',
    hero_meta: 'Open Source auditable (Go/Rust, 0 deps externas, CI 6/6 verde) · Ejecutable 100% en local · 0 cookies',
    express_badge: 'GRATIS',
    express_meta: 'Respuesta prioritaria',
    express_title: 'Escaneo Express de tu Repo',
    express_sub: 'Introduce la URL pública de tu repositorio y tu email. Te enviaremos el informe de vulnerabilidades críticas sin compromiso.',
    express_label_repo: '1. URL del repositorio público',
    express_ph_repo: 'https://github.com/tu-startup/tu-app',
    express_label_email: '2. Tu email',
    express_ph_email: 'founder@tustartup.com',
    express_submit: 'ESCANEAR MI REPO AHORA',
    express_private: '¿Prefieres repo privado? Elige <a href="#oferta">Auditoría Profunda (199 € pago único)</a>.',
    stack_label: 'Diseñado para equipos que no pueden permitirse un hackeo.',
    prob_kicker: 'El Problema',
    prob_title: 'El 90% de las startups ignoran su deuda técnica hasta que es demasiado tarde.',
    prob_sub: 'Un solo fallo de seguridad crítico antes de lanzar o levantar inversión puede frenar meses de producto.',
    prob1_num: '6 meses',
    prob1_title: 'De retraso en tu lanzamiento',
    prob1_desc: 'Parchear de urgencia en producción multiplica costes y congela tu roadmap cuando más velocidad necesitas.',
    prob2_num: 'Pérdida total',
    prob2_title: 'De la confianza de tus inversores',
    prob2_desc: 'Un incidente o secreto filtrado en GitHub destruye meses de credibilidad en plena due diligence o beta abierta.',
    prob3_num: 'Multas',
    prob3_title: 'Por fugas de datos',
    prob3_desc: 'Exponer datos de clientes o credenciales API sin controles previos puede acarrear sanciones RGPD y bajas masivas.',
    sol_kicker: 'La Solución',
    sol_title: 'Sentinel-IA: Tu guardia de seguridad automatizada.',
    sol_sub: 'No esperes a ser el próximo caso de estudio de un ciberataque.',
    sol1_badge: 'Detección',
    sol1_title: 'Detección en Minutos',
    sol1_desc: 'Analizamos tu código en busca de fallos críticos, claves expuestas, ejecuciones inseguras y deuda técnica peligrosa.',
    sol2_badge: 'Accionable',
    sol2_title: 'Reporte Claro',
    sol2_desc: 'Sin ruido ni PDFs eternos de relleno: te decimos exactamente qué está roto, dónde está y cómo arreglarlo.',
    sol3_badge: 'Directo',
    sol3_title: 'Sin Complicaciones',
    sol3_desc: 'Sin reuniones de 1 hora ni ciclos eternos de ventas. Envías el enlace y recibes resultados listos para parchear.',
    offer_kicker: 'La Oferta de Hoy',
    offer_title: 'Empieza gratis. Escala solo si ves valor real.',
    offer_sub: 'Sin suscripciones forzosas ni permanencias. Paga únicamente cuando necesites una auditoría completa lista para lanzar.',
    t1_badge: 'Validación rápida',
    t1_title: '1. Escaneo Express',
    t1_price: 'GRATIS',
    t1_sub: 'Sin tarjeta · Sin compromiso',
    t1_li1: 'Análisis de un repositorio público.',
    t1_li2: 'Informe de vulnerabilidades críticas.',
    t1_li3: '<strong>Ideal para:</strong> validar la necesidad.',
    t1_cta: 'ESCANEAR MI REPO AHORA',
    t2_badge: 'Oferta de hoy · Pago único',
    t2_title: '2. Auditoría Profunda',
    t2_sub: 'Pago único · Sin compromiso ni suscripción',
    t2_li1: 'Análisis de repositorios privados.',
    t2_li2: 'Plan de remediación paso a paso.',
    t2_li3: 'Soporte prioritario por email.',
    t2_li4: '<strong>Ideal para:</strong> equipos que van a lanzar pronto.',
    t2_cta: 'QUIERO AUDITORÍA PROFUNDA',
    t3_badge: 'Próximamente',
    t3_title: '3. Monitorización Continua',
    t3_sub: 'Acceso anticipado para equipos maduros',
    t3_li1: 'Alertas en tiempo real.',
    t3_li2: 'Integración con CI/CD.',
    t3_li3: '<strong>Ideal para:</strong> equipos maduros.',
    t3_cta: 'Avísame al lanzar',
    offer_note: '¿Buscas la plataforma completa Open Source (AGPL-3.0), servidor MCP local, licencias anuales Enterprise (149 € / 490 €) o White Label? <a href="/enterprise.html">Ver Sentinel-IA Workbench &amp; Enterprise →</a>',
    faq_kicker: 'Preguntas Frecuentes',
    faq_title: 'Todo claro antes de enviar tu repo',
    faq1_q: '¿Es seguro subir mi código?',
    faq1_a: 'Sí. Usamos cifrado de extremo a extremo y no almacenamos tu código más allá del análisis. Y si prefieres no compartir acceso a tu repo privado, puedes auditar nuestro motor open source (AGPL-3.0) y ejecutar <code>sentinel debt-radar</code> 100% en local en tu máquina.',
    faq2_q: '¿Qué tecnologías analizáis?',
    faq2_a: 'Node.js, Python, React, Vue, Go, Rust y cualquier stack basado en Git (incluido escaneo de secretos expuestos y configuraciones inseguras).',
    faq3_q: '¿Qué pasa si encuentro un fallo crítico?',
    faq3_a: 'Te lo notificamos inmediatamente con la ubicación exacta y las instrucciones claras para parchearlo antes de que llegue a producción o afecte a tus usuarios.',
    m_audit_kicker: 'Pago único seguro vía PayPal',
    m_audit_title: 'Auditoría Profunda — 199 €',
    m_audit_sum: 'Repos privados + plan de remediación paso a paso + soporte prioritario por email — <strong>199,00 EUR</strong> (pago único vía PayPal o tarjeta; factura con NIF/CIF bajo petición).',
    m_audit_name: 'Nombre completo',
    m_audit_email: 'Email donde recibir el informe',
    m_audit_stack: 'Repo o stack principal (opcional)',
    m_audit_terms: 'Acepto los <a href="/terminos.html">Términos de Servicio</a> y la <a href="/reembolsos.html">Política de Reembolsos</a>. El análisis comienza tras confirmarse el cobro liquidado (<code>COMPLETED</code>).',
    m_audit_submit: 'Continuar al pago (199 €)',
    m_wait_kicker: 'Acceso anticipado',
    m_wait_title: 'Monitorización Continua (SaaS)',
    m_wait_sum: 'Te avisaremos cuando abramos el acceso a alertas en tiempo real e integración CI/CD.',
    m_wait_email: 'Email corporativo',
    m_wait_stack: 'Stack o CI/CD (opcional)',
    m_wait_submit: 'Unirme a la lista prioritaria',
    close_btn: 'Cerrar',
    footer_enterprise: 'Plataforma Enterprise',
    footer_terms: 'Términos',
    footer_privacy: 'Privacidad',
    footer_refunds: 'Reembolsos',
    msg_bad_url: 'Introduce una URL válida que empiece por https:// (ej. https://github.com/tu-org/tu-repo).',
    msg_bad_email: 'Introduce un email válido.',
    msg_bad_name_email: 'Introduce tu nombre completo y un email válido.',
    msg_bad_terms: 'Debes aceptar los Términos de Servicio y la Política de Reembolsos.',
    msg_express_sending: 'Poniendo tu repositorio en cola de análisis...',
    msg_express_ok: '¡Listo! Hemos enviado confirmación a tu email y arrancamos el escaneo de tu repo.',
    msg_audit_sending: 'Preparando pago seguro con PayPal...',
    msg_audit_reserved: '¡Solicitud reservada! Te enviamos el enlace directo de pago (199 €) a tu correo en unos minutos.',
    msg_wait_ok: 'Apuntado. Te avisaremos antes del lanzamiento público.',
    msg_err_prefix: 'No se pudo enviar'
  },
  en: {
    page_title: 'Sentinel-IA — Is your code putting your startup at risk? Free Express Scan',
    nav_problem: 'Problem',
    nav_solution: 'Solution',
    nav_offer: 'Offer',
    nav_faq: 'FAQ',
    nav_enterprise: 'Enterprise Platform',
    nav_cta: 'Scan my repo',
    hero_eyebrow: 'Today’s offer · Free Express Scan in <5 min',
    hero_title: 'Is your code a <span class="accent-danger">risk</span> to your startup?',
    hero_subtitle: 'We detect critical vulnerabilities, exposed secrets, and high-impact tech debt in your repository in under 5 minutes. <strong>No commitment. No risk.</strong>',
    hero_cta_primary: 'SCAN MY REPO NOW',
    hero_cta_secondary: 'Deep Audit — 199 €',
    hero_meta: 'Auditable Open Source (Go/Rust, 0 external core deps, green CI) · Runs 100% locally · 0 cookies',
    express_badge: 'FREE',
    express_meta: 'Priority turnaround',
    express_title: 'Free Express Repo Scan',
    express_sub: 'Drop your public repository URL and email. We will send you a crisp report of critical vulnerabilities with no strings attached.',
    express_label_repo: '1. Public repository URL',
    express_ph_repo: 'https://github.com/your-startup/your-app',
    express_label_email: '2. Your email',
    express_ph_email: 'founder@yourstartup.com',
    express_submit: 'SCAN MY REPO NOW',
    express_private: 'Need a private repo? Choose <a href="#oferta">Deep Audit (199 € one-time)</a>.',
    stack_label: 'Trusted by stacks and teams that cannot afford a breach.',
    prob_kicker: 'The Problem',
    prob_title: '90% of startups ignore technical debt until it is too late.',
    prob_sub: 'A single critical flaw right before launch or fundraising can stall months of execution.',
    prob1_num: '6 months',
    prob1_title: 'Launch delay',
    prob1_desc: 'Emergency patching in production multiplies costs and freezes your roadmap when speed matters most.',
    prob2_num: 'Total loss',
    prob2_title: 'Of investor trust',
    prob2_desc: 'A breach or leaked secret on GitHub wrecks months of credibility during due diligence or public beta.',
    prob3_num: 'Fines',
    prob3_title: 'From data leaks',
    prob3_desc: 'Exposing customer data or API credentials without safeguards risks GDPR penalties and immediate churn.',
    sol_kicker: 'The Solution',
    sol_title: 'Sentinel-IA: Your automated security guard.',
    sol_sub: 'Do not become the next cyberattack case study.',
    sol1_badge: 'Detection',
    sol1_title: 'Detection in Minutes',
    sol1_desc: 'We scan your codebase for critical flaws, leaked keys, unsafe execution paths, and dangerous tech debt.',
    sol2_badge: 'Actionable',
    sol2_title: 'Clear Reporting',
    sol2_desc: 'No bloat or 80-page filler PDFs: exact file, line number, why it matters, and how to fix it.',
    sol3_badge: 'Direct',
    sol3_title: 'Zero Friction',
    sol3_desc: 'No 1-hour discovery calls or long sales cycles. Share the repo URL and get patch-ready results.',
    offer_kicker: 'Today’s Offer',
    offer_title: 'Start free. Upgrade only when you see real value.',
    offer_sub: 'No forced subscriptions or lock-in. Pay once only when you want a launch-ready deep audit.',
    t1_badge: 'Quick validation',
    t1_title: '1. Express Scan',
    t1_price: 'FREE',
    t1_sub: 'No card · No commitment',
    t1_li1: 'Public repository security scan.',
    t1_li2: 'Critical vulnerabilities & secrets summary.',
    t1_li3: '<strong>Best for:</strong> validating risk fast.',
    t1_cta: 'SCAN MY REPO NOW',
    t2_badge: 'Today’s offer · One-time',
    t2_title: '2. Deep Audit',
    t2_sub: 'One-time payment · No subscription',
    t2_li1: 'Private repository analysis.',
    t2_li2: 'Step-by-step remediation plan.',
    t2_li3: 'Priority email support.',
    t2_li4: '<strong>Best for:</strong> teams shipping soon.',
    t2_cta: 'GET DEEP AUDIT',
    t3_badge: 'Coming soon',
    t3_title: '3. Continuous Monitoring',
    t3_sub: 'Early access for mature teams',
    t3_li1: 'Real-time vulnerability alerts.',
    t3_li2: 'CI/CD pipeline integration.',
    t3_li3: '<strong>Best for:</strong> scaling engineering teams.',
    t3_cta: 'Notify me at launch',
    offer_note: 'Looking for the open-source Workbench (AGPL-3.0), local MCP server, annual Enterprise licenses (149 € / 490 €), or White Label? <a href="/enterprise.html">Explore Sentinel-IA Workbench &amp; Enterprise →</a>',
    faq_kicker: 'FAQ',
    faq_title: 'Everything clear before sending your repo',
    faq1_q: 'Is it safe to share my code?',
    faq1_a: 'Yes. We use end-to-end encryption and do not retain your code beyond the analysis. And if you prefer not to share private repo access, you can audit our open-source engine (AGPL-3.0) and run <code>sentinel debt-radar</code> 100% locally on your own machine.',
    faq2_q: 'Which stacks do you support?',
    faq2_a: 'Node.js, Python, React, Vue, Go, Rust, and any Git-based stack (including hardcoded secrets and unsafe configuration checks).',
    faq3_q: 'What happens if a critical flaw is found?',
    faq3_a: 'We notify you right away with the exact location and clear patching steps before it reaches production or customers.',
    m_audit_kicker: 'Secure one-time PayPal checkout',
    m_audit_title: 'Deep Audit — 199 €',
    m_audit_sum: 'Private repos + step-by-step remediation plan + priority email support — <strong>199.00 EUR</strong> (one-time via PayPal or card; VAT invoice available on request).',
    m_audit_name: 'Full name',
    m_audit_email: 'Email for report delivery',
    m_audit_stack: 'Repo or primary stack (optional)',
    m_audit_terms: 'I accept the <a href="/terminos.html">Terms of Service</a> and <a href="/reembolsos.html">Refund Policy</a>. Work starts once payment settles (<code>COMPLETED</code>).',
    m_audit_submit: 'Continue to PayPal (199 €)',
    m_wait_kicker: 'Early access',
    m_wait_title: 'Continuous Monitoring (SaaS)',
    m_wait_sum: 'We will notify you when real-time alerts and CI/CD integration open.',
    m_wait_email: 'Work email',
    m_wait_stack: 'Stack or CI/CD (optional)',
    m_wait_submit: 'Join priority waitlist',
    close_btn: 'Close',
    footer_enterprise: 'Enterprise Platform',
    footer_terms: 'Terms',
    footer_privacy: 'Privacy',
    footer_refunds: 'Refunds',
    msg_bad_url: 'Enter a valid URL starting with https:// (e.g. https://github.com/your-org/your-repo).',
    msg_bad_email: 'Enter a valid email address.',
    msg_bad_name_email: 'Enter your full name and a valid email address.',
    msg_bad_terms: 'Please accept the Terms of Service and Refund Policy.',
    msg_express_sending: 'Queuing your repository scan...',
    msg_express_ok: 'Done! We sent confirmation to your inbox and started your Express scan.',
    msg_audit_sending: 'Preparing secure PayPal checkout...',
    msg_audit_reserved: 'Reserved! We are sending your direct 199 € payment link shortly.',
    msg_wait_ok: 'You are on the list. We will reach out before public launch.',
    msg_err_prefix: 'Could not submit'
  }
};

function detectInitialLang() {
  const params = new URLSearchParams(window.location.search);
  const qp = (params.get('lang') || '').toLowerCase();
  if (qp === 'en' || qp === 'es') return qp;
  try {
    const saved = localStorage.getItem('sentinel_lang');
    if (saved === 'en' || saved === 'es') return saved;
  } catch {
    // Ignore storage restriction
  }
  const nav = (navigator.language || 'es').toLowerCase();
  return nav.startsWith('es') ? 'es' : 'en';
}

let currentLang = detectInitialLang();

function t(key) {
  return (I18N[currentLang] && I18N[currentLang][key]) || I18N.es[key] || key;
}

const langToggle = document.getElementById('lang-toggle');

function applyLanguage(lang) {
  currentLang = lang === 'en' ? 'en' : 'es';
  document.documentElement.lang = currentLang;
  document.title = t('page_title');
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    el.textContent = t(el.dataset.i18n);
  });
  document.querySelectorAll('[data-i18n-html]').forEach((el) => {
    el.innerHTML = t(el.dataset.i18nHtml);
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
    el.setAttribute('placeholder', t(el.dataset.i18nPlaceholder));
  });
  if (langToggle) {
    langToggle.textContent = currentLang === 'es' ? 'EN' : 'ES';
  }
  try {
    localStorage.setItem('sentinel_lang', currentLang);
  } catch {
    // Ignore storage restriction
  }
}

if (langToggle) {
  langToggle.addEventListener('click', () => {
    applyLanguage(currentLang === 'es' ? 'en' : 'es');
  });
}

applyLanguage(currentLang);

// --- Load PayPal config ---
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
      expressFeedback.textContent = t('msg_bad_url');
      expressFeedback.className = 'form-feedback err';
      return;
    }
    if (!email || !email.includes('@')) {
      expressFeedback.textContent = t('msg_bad_email');
      expressFeedback.className = 'form-feedback err';
      return;
    }

    const submitBtn = expressForm.querySelector('button[type="submit"]');
    if (submitBtn) submitBtn.disabled = true;
    expressFeedback.textContent = t('msg_express_sending');
    expressFeedback.className = 'form-feedback';

    try {
      const res = await fetch('/api/lead', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          repo_url: repoUrl,
          email,
          plan: 'Escaneo Express Gratuito',
          message: `Lead magnet (${currentLang.toUpperCase()}) desde sentinel.nexusaiholding.com`,
          website,
          submitted_at: new Date().toISOString()
        })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error((data && data.error) || `HTTP ${res.status}`);
      }
      expressFeedback.textContent = t('msg_express_ok');
      expressFeedback.className = 'form-feedback ok';
      expressForm.reset();
    } catch (err) {
      expressFeedback.textContent = `${t('msg_err_prefix')} (${err.message}). contacto@nexusaiholding.com`;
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
      auditFeedback.textContent = t('msg_bad_name_email');
      auditFeedback.className = 'form-feedback err';
      return;
    }
    if (!acceptedTerms) {
      auditFeedback.textContent = t('msg_bad_terms');
      auditFeedback.className = 'form-feedback err';
      return;
    }

    if (auditSubmit) auditSubmit.disabled = true;
    auditFeedback.textContent = t('msg_audit_sending');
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
        auditFeedback.textContent = `${t('msg_err_prefix')} (${err.message}).`;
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
            message: `Checkout 199 € (${currentLang.toUpperCase()}) iniciado hacia PayPal Payment Link.`,
            submitted_at: new Date().toISOString()
          })
        });
      } catch {
        // Non-blocking: still redirect to PayPal
      }
      window.location.assign(auditLink);
      return;
    }

    // Mode 3: Immediate lead registration fallback
    try {
      const res = await fetch('/api/lead', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: customerName,
          email: customerEmail,
          company,
          plan: 'Auditoría Profunda (199 €)',
          message: `Solicitud prioritaria Auditoría Profunda 199 € (${currentLang.toUpperCase()}).`,
          submitted_at: new Date().toISOString()
        })
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      auditFeedback.textContent = t('msg_audit_reserved');
      auditFeedback.className = 'form-feedback ok';
      auditForm.reset();
    } catch (err) {
      auditFeedback.textContent = `${t('msg_err_prefix')} (${err.message}). contacto@nexusaiholding.com`;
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
      waitlistFeedback.textContent = t('msg_bad_email');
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
          message: `Interés en alertas CI/CD (${currentLang.toUpperCase()}).`,
          submitted_at: new Date().toISOString()
        })
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      waitlistFeedback.textContent = t('msg_wait_ok');
      waitlistFeedback.className = 'form-feedback ok';
      waitlistForm.reset();
    } catch (err) {
      waitlistFeedback.textContent = `${t('msg_err_prefix')} (${err.message}).`;
      waitlistFeedback.className = 'form-feedback err';
    }
  });
}
