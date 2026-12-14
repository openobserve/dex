// Cloudflare Turnstile for the pages that send verification emails (sign-up, password reset).
// The page renders <div id="captcha" data-sitekey="..." data-action="..."> only when the captcha
// is on. o2Captcha.token() resolves with a fresh token, or '' when the captcha is off, and always
// settles: a script that never loads or a check that stalls rejects instead of hanging the button.
// Tokens are single use, so every send asks for a new one. The widget stays hidden unless
// Cloudflare needs the visitor to click a checkbox.
window.o2Captcha = (function () {
  const container = document.getElementById('captcha');
  if (!container || !container.dataset.sitekey) {
    return { token: () => Promise.resolve('') };
  }

  // How long api.js may take to load, and how long the hidden check may run before Cloudflare
  // either answers or shows a checkbox. Once a checkbox is shown the visitor gets as long as they
  // need, and Turnstile's own timeout-callback ends it.
  const LOAD_TIMEOUT_MS = 15000;
  const CHECK_TIMEOUT_MS = 30000;

  function captchaError(message) {
    const err = new Error(message);
    err.captcha = true;
    return err;
  }
  const FAILED = "We couldn't verify you're human. Try again.";
  const UNAVAILABLE = "We couldn't load the human check. Disable content blockers for this page and try again.";

  let widgetId = null;
  let waiting = null;
  let checkTimer = null;
  let resolveReady, rejectReady;
  const ready = new Promise((resolve, reject) => { resolveReady = resolve; rejectReady = reject; });
  ready.catch(() => {});
  const loadTimer = setTimeout(() => rejectReady(captchaError(UNAVAILABLE)), LOAD_TIMEOUT_MS);

  function settle(err, token) {
    if (checkTimer) { clearTimeout(checkTimer); checkTimer = null; }
    if (!waiting) return;
    const w = waiting;
    waiting = null;
    if (err) w.reject(err); else w.resolve(token);
  }

  window.o2TurnstileLoaded = function () {
    clearTimeout(loadTimer);
    try {
      widgetId = window.turnstile.render(container, {
        sitekey: container.dataset.sitekey,
        action: container.dataset.action,
        execution: 'execute',
        appearance: 'interaction-only',
        retry: 'never',
        callback: (token) => settle(null, token),
        'error-callback': () => { settle(captchaError(FAILED)); return true; },
        'expired-callback': () => settle(captchaError(FAILED)),
        'timeout-callback': () => settle(captchaError(FAILED)),
        'before-interactive-callback': () => {
          if (checkTimer) { clearTimeout(checkTimer); checkTimer = null; }
        },
      });
      resolveReady();
    } catch (e) {
      rejectReady(captchaError(UNAVAILABLE));
    }
  };

  const script = document.createElement('script');
  // Cloudflare requires api.js to be loaded from its own origin, never proxied or cached.
  script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=o2TurnstileLoaded';
  script.async = true;
  script.defer = true;
  script.onerror = () => { clearTimeout(loadTimer); rejectReady(captchaError(UNAVAILABLE)); };
  document.head.appendChild(script);

  return {
    token() {
      return ready.then(() => new Promise((resolve, reject) => {
        settle(captchaError(FAILED));
        waiting = { resolve, reject };
        checkTimer = setTimeout(() => settle(captchaError(FAILED)), CHECK_TIMEOUT_MS);
        try {
          window.turnstile.reset(widgetId);
          window.turnstile.execute(widgetId);
        } catch (e) {
          settle(captchaError(FAILED));
        }
      }));
    },
  };
})();
