// Cloudflare Turnstile for the pages that send verification emails (sign-up, password reset).
// The page renders <div id="captcha" data-sitekey="..." data-action="..."> only when the captcha
// is on. o2Captcha.token() resolves with a fresh token, or '' when the captcha is off. Tokens are
// single use, so every send asks for a new one. The widget stays hidden unless Cloudflare needs
// the visitor to click a checkbox.
window.o2Captcha = (function () {
  const container = document.getElementById('captcha');
  if (!container || !container.dataset.sitekey) {
    return { token: () => Promise.resolve('') };
  }

  function captchaError(message) {
    const err = new Error(message);
    err.captcha = true;
    return err;
  }
  const FAILED = "We couldn't verify you're human. Try again.";

  let widgetId = null;
  let waiting = null;
  let resolveReady, rejectReady;
  const ready = new Promise((resolve, reject) => { resolveReady = resolve; rejectReady = reject; });
  ready.catch(() => {});

  function settle(err, token) {
    if (!waiting) return;
    const w = waiting;
    waiting = null;
    if (err) w.reject(err); else w.resolve(token);
  }

  window.o2TurnstileLoaded = function () {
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
    });
    resolveReady();
  };

  const script = document.createElement('script');
  // Cloudflare requires api.js to be loaded from its own origin, never proxied or cached.
  script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=o2TurnstileLoaded';
  script.async = true;
  script.defer = true;
  script.onerror = () => rejectReady(captchaError("We couldn't load the human check. Disable content blockers for this page and try again."));
  document.head.appendChild(script);

  return {
    token() {
      return ready.then(() => new Promise((resolve, reject) => {
        settle(captchaError(FAILED));
        waiting = { resolve, reject };
        window.turnstile.reset(widgetId);
        window.turnstile.execute(widgetId);
      }));
    },
  };
})();
