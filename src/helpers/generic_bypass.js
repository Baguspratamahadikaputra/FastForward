/**
 * Smart generic link-shortener & multi-step safelink bypass engine.
 *
 * Designed to run ONLY when no site-specific module in src/bypasses/ matched,
 * with strict safeguards so ordinary websites, login/payment flows, and
 * CAPTCHA / anti-bot challenges are never interacted with.
 */

const EXCLUDED_EXACT_OR_SUFFIX_HOSTS = [
  'google.com',
  'googleapis.com',
  'googleusercontent.com',
  'youtube.com',
  'youtu.be',
  'gmail.com',
  'github.com',
  'githubusercontent.com',
  'gitlab.com',
  'bitbucket.org',
  'stackoverflow.com',
  'stackexchange.com',
  'microsoft.com',
  'live.com',
  'outlook.com',
  'office.com',
  'azure.com',
  'apple.com',
  'icloud.com',
  'amazon.com',
  'amazonaws.com',
  'cloudflare.com',
  'paypal.com',
  'stripe.com',
  'wise.com',
  'square.com',
  'shopify.com',
  'discord.com',
  'discordapp.com',
  'slack.com',
  'notion.so',
  'figma.com',
  'linear.app',
  'reddit.com',
  'twitter.com',
  'x.com',
  'facebook.com',
  'messenger.com',
  'instagram.com',
  'whatsapp.com',
  'telegram.org',
  'linkedin.com',
  'twitch.tv',
  'spotify.com',
  'netflix.com',
  'wikipedia.org',
  'wikimedia.org',
  'openai.com',
  'chatgpt.com',
  'anthropic.com',
  'claude.ai',
  'huggingface.co',
  'vercel.com',
  'netlify.com',
  'dropbox.com',
  'zoom.us',
  'steam.com',
  'steampowered.com',
  'epicgames.com',
  'mozilla.org',
  'localhost',
];

const EXCLUDED_TLDS = ['.gov', '.edu', '.mil', '.bank', '.int'];

const EXCLUDED_HOST_LABELS = new Set([
  'login',
  'signin',
  'sign-in',
  'signup',
  'sign-up',
  'auth',
  'oauth',
  'sso',
  'account',
  'accounts',
  'checkout',
  'pay',
  'payment',
  'payments',
  'billing',
  'bank',
  'banking',
  'wallet',
  'mail',
  'webmail',
  'admin',
  'console',
  'dashboard',
]);

const STRONG_SAFELINK_SELECTORS = [
  '#wpsafelinkhuman',
  '#wpsafe-time',
  '#wpsafe-wait',
  '#wpsafe-link',
  '#wpsafe-snp',
  'input[name="newwpsafelink"]',
  'input[name="wpsafelink"]',
  'input[name="safelink_redirect"]',
  'input[name="ad_form_data"]',
  'form#go-link',
  'form#link-view',
  'form[action*="safelink"]',
  'form[action*="/links/go"]',
  '#tp-snp2',
  '#tp-time',
  '#btn6',
  '#btn7',
  '#gotolink',
  '#getlink',
  '#get-link',
  'a.get-link',
  '#soralink',
  '#yuidea',
  '#skip_button',
  '#skip_ad_button',
  '.safelink-btn',
  '.safelink-box',
  '[data-wpsafelink]',
];

const TIMER_SELECTORS = [
  '#timer',
  '#countdown',
  '.countdown',
  '#counter',
  '#sec',
  '#seconds',
  '#wait',
  '#time',
  '.timer',
  '.counter',
  '[id*="countdown"]',
  '[id*="safelink"]',
  '[id*="getlink"]',
  '[id*="gotolink"]',
  '[class*="countdown"]',
  '[class*="safelink"]',
  '[class*="wpsafe"]',
];

const SAFELINK_PARAM_NAMES_STRICT = [
  'safelink_redirect',
  'wpsafelink',
  'newwpsafelink',
  'safelink',
  'getlink',
  'go_link',
  'adlinkfly',
];

const SAFELINK_PARAM_NAMES_GENERIC = [
  'go',
  'url',
  'target',
  'dest',
  'destination',
  'link',
  'out',
  'redirect',
  'redirect_url',
  'r',
  'u',
  'to',
  'next',
  'id',
  'token',
];

const DIRECT_LINK_SELECTORS = [
  'a.get-link[href]',
  'a#get-link[href]',
  'a#getlink[href]',
  'a#gotolink[href]',
  'a#go-link[href]',
  'a#btn7[href]',
  'a#skip_button[href]',
  'a#skip_ad_button[href]',
  'a.btn-go[href]',
  'a.safelink-btn[href]',
  'a[data-safelink-url]',
  'a[data-url]',
  'a[data-link]',
  'a[data-href]',
  'a[data-target]',
  'a[data-redirect]',
  'button[data-url]',
  'button[data-link]',
  'button[data-href]',
  'button[data-target]',
  'button[data-redirect]',
];

const HIDDEN_INPUT_NAMES = [
  'newwpsafelink',
  'wpsafelink',
  'safelink_redirect',
  'safelink',
  'link',
  'target',
  'url',
  'go',
  'destination',
  'redirect',
];

const CAPTCHA_SELECTORS = [
  '.g-recaptcha',
  'iframe[src*="recaptcha"]',
  'iframe[src*="google.com/recaptcha"]',
  '.h-captcha',
  'iframe[src*="hcaptcha.com"]',
  '.cf-turnstile',
  'iframe[src*="challenges.cloudflare.com"]',
  'iframe[src*="turnstile"]',
  '#challenge-form',
  '#cf-challenge-running',
  '#challenge-stage',
  '.altcha',
  'altcha-widget',
];

const CAPTCHA_TEXT_RE =
  /\b(verify you are human|verify you're human|i am not a robot|i'm not a robot|checking your browser|prove you(?:'re| are) human|complete the security check|bot verification|human verification|security verification)\b/i;

const SAFELINK_TEXT_PATTERNS = [
  /\bstep\s*\d+\s*(?:of|\/)\s*\d+\b/i,
  /\bplease wait\s+\d+\s*(?:s|sec|second|seconds)\b/i,
  /\bscroll down\s+(?:and|to)\s+click\b/i,
  /\bclick\s+(?:here\s+)?to\s+verify\b/i,
  /\bclick\s+(?:here\s+)?to\s+continue\b/i,
  /\bdual\s+tap\s+to\s+verify\b/i,
  /\bgenerating\s+(?:your\s+)?link\b/i,
  /\byour\s+link\s+is\s+(?:almost\s+)?ready\b/i,
  /\bget\s+(?:your\s+)?link\b/i,
  /\bgo\s+to\s+(?:your\s+)?link\b/i,
  /\bredirecting\s+(?:you\s+)?in\s+\d+/i,
  /\bunlock(?:ing)?\s+(?:your\s+)?link\b/i,
  /\bseconds?\s+remaining\b/i,
];

// Ranked button patterns: lower priority number = clicked first (closer to final link)
const BUTTON_RULES = [
  {
    priority: 1,
    kind: 'final',
    re: /^(?:get\s+(?:your\s+)?link|go\s+to\s+(?:your\s+)?link|open\s+(?:your\s+)?link|go\s+to\s+destination|skip\s+ad|skip\s+ads|skip\s+this\s+ad|unlock\s+(?:your\s+)?link|visit\s+link|view\s+link|show\s+link|reveal\s+link|take\s+me\s+there|proceed\s+to\s+link|click\s+(?:here\s+)?to\s+get\s+(?:your\s+)?link|continue\s+to\s+(?:your\s+)?link|continue\s+to\s+destination|go\s+to\s+final\s+link)$/i,
  },
  {
    priority: 2,
    kind: 'continue',
    re: /^(?:continue|click\s+(?:here\s+)?to\s+continue|tap\s+(?:here\s+)?to\s+continue|next\s+step|go\s+to\s+next\s+step|continue\s+to\s+next\s+step|next|proceed|generate\s+(?:your\s+)?link|click\s+(?:here\s+)?to\s+generate(?:\s+link)?|tap\s+(?:here\s+)?to\s+generate(?:\s+link)?|generate|open\s*[-–]\s*continue|i(?:'m| am)\s+ready|go\s+next|final\s+step|continue\s*\(\d+\/\d+\)|next\s*\(\d+\/\d+\)|continue\s*\d+\/\d+|next\s*\d+\/\d+)$/i,
  },
  {
    priority: 3,
    kind: 'verify',
    re: /^(?:click\s+(?:here\s+)?to\s+verify|tap\s+(?:here\s+)?to\s+verify|dual\s+tap\s+to\s+verify|click\s+(?:here\s+)?to\s+start|start\s+verification|verify\s+(?:step|link|now)|verify|step\s*\d+)$/i,
  },
];

// Reject button labels that belong to real account/human/security flows
const BUTTON_DENY_RE =
  /\b(human|robot|captcha|turnstile|email|e-mail|phone|sms|otp|2fa|identity|password|login|log in|sign in|sign up|account|payment|pay now|checkout|order|purchase|subscribe|download app|install|allow notification|accept|cookies?|consent|agree|terms|privacy)\b/i;

const AD_OR_TRACKER_HOSTS = [
  'doubleclick.net',
  'googlesyndication.com',
  'googleadservices.com',
  'adsterra.com',
  'highperformanceformat.com',
  'profitablegatecpm.com',
  'popads.net',
  'popcash.net',
  'propellerads.com',
  'monetag.com',
  'hilltopads.net',
  'exoclick.com',
  'juicyads.com',
  'admaven.com',
  'ad-maven.com',
  'onclickads.net',
  'trafficjunky.net',
  'realsrv.com',
];

function isPrivateIp(hostname) {
  if (
    hostname === 'localhost' ||
    hostname === '[::1]' ||
    /^127(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}$/.test(hostname)
  ) {
    return true;
  }
  const parts = hostname.split('.');
  if (parts.length === 4 && parts.every((p) => /^\d+$/.test(p))) {
    const a = Number(parts[0]);
    const b = Number(parts[1]);
    if (a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
  }
  return false;
}

export function isExcludedHost(hostname) {
  if (!hostname || typeof hostname !== 'string') return true;
  const host = hostname.toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
  if (!host || isPrivateIp(host)) return true;

  for (const tld of EXCLUDED_TLDS) {
    if (host.endsWith(tld)) return true;
  }

  for (const domain of EXCLUDED_EXACT_OR_SUFFIX_HOSTS) {
    if (host === domain || host.endsWith('.' + domain)) {
      return true;
    }
  }

  // Handle country-code Google/Amazon domains (e.g., google.co.id, amazon.co.uk)
  if (/^(?:[^.]+\.)*google\.[a-z]{2,3}(?:\.[a-z]{2})?$/.test(host)) return true;
  if (/^(?:[^.]+\.)*amazon\.[a-z]{2,3}(?:\.[a-z]{2})?$/.test(host)) return true;

  const labels = host.split('.');
  if (labels.some((label) => EXCLUDED_HOST_LABELS.has(label))) {
    return true;
  }

  return false;
}

function isAdHost(hostname) {
  const host = (hostname || '').toLowerCase();
  return AD_OR_TRACKER_HOSTS.some(
    (ad) => host === ad || host.endsWith('.' + ad)
  );
}

function isValidExternalHttpUrl(candidate, currentHref, requireDiffOrigin = false) {
  if (typeof candidate !== 'string') return null;
  const trimmed = candidate.trim();
  if (!/^https?:\/\//i.test(trimmed)) return null;

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) return null;
  if (!parsed.hostname || !parsed.hostname.includes('.')) return null;
  if (isPrivateIp(parsed.hostname.toLowerCase())) return null;
  if (isAdHost(parsed.hostname)) return null;

  if (currentHref) {
    try {
      const current = new URL(currentHref);
      if (parsed.href.split('#')[0] === current.href.split('#')[0]) {
        return null;
      }
      if (requireDiffOrigin && parsed.hostname === current.hostname) {
        return null;
      }
    } catch {
      // Ignore malformed currentHref
    }
  }

  return parsed.href;
}

function tryBase64Decode(str) {
  if (typeof str !== 'string') return null;
  const cleaned = str.trim().replace(/\s+/g, '');
  if (cleaned.length < 12 || cleaned.length > 4096) return null;
  if (!/^[A-Za-z0-9+/=_-]+$/.test(cleaned)) return null;

  let normalized = cleaned.replace(/-/g, '+').replace(/_/g, '/');
  while (normalized.length % 4 !== 0) {
    normalized += '=';
  }

  try {
    const decoded = atob(normalized);
    if (!decoded || !/^[\x20-\x7E]+$/.test(decoded)) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

export function decodeCandidateUrl(
  raw,
  currentHref = '',
  requireDiffOrigin = true
) {
  if (typeof raw !== 'string') return null;
  const input = raw.trim();
  if (!input) return null;

  const candidates = [input];

  // Up to 2 passes of URL-decoding
  let last = input;
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(last);
      if (next !== last) {
        candidates.push(next);
        last = next;
      } else {
        break;
      }
    } catch {
      break;
    }
  }

  for (const candidate of candidates) {
    const direct = isValidExternalHttpUrl(
      candidate,
      currentHref,
      requireDiffOrigin
    );
    if (direct) return direct;

    const b64 = tryBase64Decode(candidate);
    if (!b64) continue;

    const b64Url = isValidExternalHttpUrl(b64, currentHref, requireDiffOrigin);
    if (b64Url) return b64Url;

    // Common WP Safelink v2/v3 pattern: Base64-encoded JSON {"link":"https://..."} or {"url":"..."}
    if (b64.startsWith('{') && b64.endsWith('}')) {
      try {
        const obj = JSON.parse(b64);
        for (const key of ['link', 'url', 'target', 'destination', 'redirect']) {
          if (typeof obj[key] === 'string') {
            const nested = isValidExternalHttpUrl(
              obj[key],
              currentHref,
              requireDiffOrigin
            );
            if (nested) return nested;
          }
        }
      } catch {
        // Not valid JSON
      }
    }
  }

  return null;
}

export function hasSensitiveForm(doc) {
  if (!doc || !doc.querySelector) return false;
  return Boolean(
    doc.querySelector(
      'input[type="password"], input[autocomplete^="cc-"], input[name*="cardnumber" i], input[name*="cvv" i]'
    )
  );
}

export function hasCaptchaOrBotCheck(doc) {
  if (!doc || !doc.querySelector) return false;
  for (const selector of CAPTCHA_SELECTORS) {
    try {
      if (doc.querySelector(selector)) return true;
    } catch {
      // Ignore unsupported selectors
    }
  }
  const text = (doc.body && doc.body.innerText) || '';
  if (text && CAPTCHA_TEXT_RE.test(text.slice(0, 6000))) {
    return true;
  }
  return false;
}

export function extractMetaRefreshUrl(doc, currentHref = '') {
  if (!doc || !doc.querySelector) return null;
  const meta = doc.querySelector('meta[http-equiv="refresh" i]');
  if (!meta) return null;
  const content = meta.getAttribute('content') || '';
  const match = content.match(/url\s*=\s*['"]?([^'";]+)['"]?/i);
  if (!match) return null;
  return isValidExternalHttpUrl(match[1], currentHref, true);
}

export function extractFromQueryParams(
  href,
  { allowGenericParams = false } = {}
) {
  let url;
  try {
    url = new URL(href);
  } catch {
    return null;
  }

  for (const name of SAFELINK_PARAM_NAMES_STRICT) {
    const val = url.searchParams.get(name);
    if (val) {
      const decoded = decodeCandidateUrl(val, href, true);
      if (decoded) return { url: decoded, source: `query:${name}` };
    }
  }

  if (allowGenericParams) {
    for (const name of SAFELINK_PARAM_NAMES_GENERIC) {
      const val = url.searchParams.get(name);
      if (val) {
        const decoded = decodeCandidateUrl(val, href, true);
        if (decoded) return { url: decoded, source: `query:${name}` };
      }
    }
  }

  return null;
}

export function extractFromHiddenInputs(doc, currentHref = '') {
  if (!doc || !doc.querySelectorAll) return null;
  for (const name of HIDDEN_INPUT_NAMES) {
    const inputs = doc.querySelectorAll(`input[name="${name}"]`);
    for (const input of inputs) {
      const value = input.value || (input.getAttribute && input.getAttribute('value'));
      if (!value) continue;
      const decoded = decodeCandidateUrl(value, currentHref, true);
      if (decoded) {
        return { url: decoded, source: `input:${name}` };
      }
    }
  }
  return null;
}

function parseOnclickRedirect(onclickText, currentHref) {
  if (!onclickText || typeof onclickText !== 'string') return null;
  const match = onclickText.match(
    /(?:location(?:\.href)?|window\.location(?:\.href)?|location\.assign|location\.replace|window\.open)\s*(?:=|\()\s*['"]([^'"]+)['"]/i
  );
  if (!match) return null;
  return decodeCandidateUrl(match[1], currentHref, true);
}

export function extractDirectSafelink(doc, currentHref = '') {
  if (!doc || !doc.querySelectorAll) return null;

  for (const selector of DIRECT_LINK_SELECTORS) {
    const nodes = doc.querySelectorAll(selector);
    for (const el of nodes) {
      const attrChecks = [
        el.getAttribute && el.getAttribute('data-safelink-url'),
        el.getAttribute && el.getAttribute('data-redirect'),
        el.getAttribute && el.getAttribute('data-target'),
        el.getAttribute && el.getAttribute('data-link'),
        el.getAttribute && el.getAttribute('data-url'),
        el.getAttribute && el.getAttribute('data-href'),
        el.getAttribute && el.getAttribute('href'),
      ];
      for (const raw of attrChecks) {
        if (!raw || raw === '#' || /^javascript:/i.test(raw)) continue;
        const decoded = decodeCandidateUrl(raw, currentHref, true);
        if (decoded) {
          return { url: decoded, source: `element:${selector}` };
        }
      }

      const onclick = el.getAttribute && el.getAttribute('onclick');
      const onclickUrl = parseOnclickRedirect(onclick, currentHref);
      if (onclickUrl) {
        return { url: onclickUrl, source: `onclick:${selector}` };
      }
    }
  }

  return null;
}

function getButtonLabel(el) {
  const raw =
    el.tagName === 'INPUT'
      ? el.value || (el.getAttribute && el.getAttribute('value')) || ''
      : el.innerText || el.textContent || '';
  return raw
    .replace(/\s+/g, ' ')
    .replace(/^[«‹←>•·\s]+/g, '')
    .replace(/[»›→>•·.!…\s]+$/g, '')
    .trim();
}

export function matchSafelinkButtonLabel(label) {
  if (!label || label.length > 60) return null;
  const cleaned = label
    .replace(/\s+/g, ' ')
    .replace(/^[«‹←>•·\s]+/g, '')
    .replace(/[»›→>•·.!…\s]+$/g, '')
    .trim();
  if (!cleaned || BUTTON_DENY_RE.test(cleaned)) return null;

  for (const rule of BUTTON_RULES) {
    if (rule.re.test(cleaned)) {
      return { priority: rule.priority, kind: rule.kind, label: cleaned };
    }
  }
  return null;
}

export function detectSafelinkSignals(doc) {
  const signals = [];
  let score = 0;

  if (!doc || !doc.querySelector) {
    return { isSafelink: false, score: 0, signals };
  }

  for (const selector of STRONG_SAFELINK_SELECTORS) {
    try {
      if (doc.querySelector(selector)) {
        score += 3;
        signals.push(`strong:${selector}`);
        if (signals.length >= 4) break;
      }
    } catch {
      // Ignore selector errors
    }
  }

  let hasTimer = false;
  for (const selector of TIMER_SELECTORS) {
    try {
      if (doc.querySelector(selector)) {
        hasTimer = true;
        signals.push(`timer:${selector}`);
        break;
      }
    } catch {
      // Ignore selector errors
    }
  }
  if (hasTimer) score += 1;

  const text = ((doc.body && doc.body.innerText) || '').slice(0, 8000);
  const textHits = [];
  for (const pattern of SAFELINK_TEXT_PATTERNS) {
    if (pattern.test(text)) {
      textHits.push(pattern.source);
      if (textHits.length >= 3) break;
    }
  }
  if (textHits.length > 0) {
    score += Math.min(2, textHits.length);
    signals.push(`text:${textHits.length}`);
  }

  // Check if a matching safelink button is present
  let hasActionButton = false;
  if (doc.querySelectorAll) {
    const controls = doc.querySelectorAll(
      'button, a, input[type="submit"], input[type="button"], [role="button"]'
    );
    for (const el of controls) {
      if (matchSafelinkButtonLabel(getButtonLabel(el))) {
        hasActionButton = true;
        signals.push('button');
        break;
      }
    }
  }
  if (hasActionButton) score += 1;

  // Require at least score >= 2 AND either a strong signature, timer, or multi-step text
  // (so a lone "Continue" or "Verify" button on a normal page NEVER activates!)
  const isSafelink =
    score >= 2 && (score >= 3 || hasTimer || textHits.length > 0);

  return { isSafelink, score, signals, hasScrollPrompt: /scroll down/i.test(text) };
}

function isElementVisibleAndEnabled(el, win) {
  if (!el || el.disabled) return false;
  if (el.hasAttribute && el.hasAttribute('hidden')) return false;
  if (el.getAttribute && el.getAttribute('aria-disabled') === 'true') {
    return false;
  }
  if (el.classList && el.classList.contains('disabled')) return false;

  const style = win && win.getComputedStyle ? win.getComputedStyle(el) : null;
  if (style) {
    if (
      style.display === 'none' ||
      style.visibility === 'hidden' ||
      parseFloat(style.opacity || '1') <= 0.05
    ) {
      return false;
    }
  }

  if (el.getBoundingClientRect) {
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) return false;
  }

  return true;
}

function getElementHref(el) {
  if (!el || !el.getAttribute) return '';
  return (el.getAttribute('href') || '').trim();
}

function canReclickElement(el, match, clickedState, now, sameLabelCooldownMs) {
  if (!clickedState) return true;
  const prev =
    typeof clickedState.get === 'function'
      ? clickedState.get(el)
      : clickedState.has && clickedState.has(el)
      ? { label: match.label.toLowerCase(), clickedAt: now, href: getElementHref(el), wasReset: false }
      : null;

  if (!prev) return true;

  // Always allow re-clicking the same DOM element when its step label or href changes
  // (common in Continue -> Generate Link -> Continue -> Get Link single-page flows).
  const currentLabel = match.label.toLowerCase();
  const currentHref = getElementHref(el);
  if (prev.label !== currentLabel) return true;
  if (currentHref && currentHref !== prev.href) return true;
  if (prev.wasReset) return true;

  // If the same label reappears on the same element after the cooldown window,
  // allow advancing it again (e.g., repeated "Continue" walls on one page).
  if (now - prev.clickedAt >= sameLabelCooldownMs) return true;

  return false;
}

export function findBestSafelinkButton(
  doc,
  win,
  clickedState = null,
  { now = Date.now(), sameLabelCooldownMs = 4500 } = {}
) {
  if (!doc || !doc.querySelectorAll) return null;

  const controls = doc.querySelectorAll(
    'button, a, input[type="submit"], input[type="button"], [role="button"]'
  );
  let best = null;

  for (const el of controls) {
    // Skip links pointing to obvious external ad networks
    if (el.tagName === 'A') {
      const href = el.getAttribute && el.getAttribute('href');
      if (href && /^https?:\/\//i.test(href)) {
        try {
          if (isAdHost(new URL(href).hostname)) continue;
        } catch {
          continue;
        }
      }
    }

    const match = matchSafelinkButtonLabel(getButtonLabel(el));
    if (!match) continue;
    const enabled = isElementVisibleAndEnabled(el, win);

    // If a previously clicked element gets hidden/disabled, mark it as reset so
    // it can be clicked immediately the moment it re-appears for the next step.
    if (!enabled) {
      if (clickedState && typeof clickedState.get === 'function') {
        const prev = clickedState.get(el);
        if (prev) prev.wasReset = true;
      }
      continue;
    }

    if (
      !canReclickElement(el, match, clickedState, now, sameLabelCooldownMs)
    ) {
      continue;
    }

    if (!best || match.priority < best.priority) {
      best = { el, ...match };
      if (best.priority === 1) break;
    }
  }

  return best;
}

function showStatusBadge(text, extBaseUrl, enabled) {
  if (!enabled || !document.body) return;

  let container = document.getElementById('ff-smart-status');
  if (!container) {
    container = document.createElement('div');
    container.id = 'ff-smart-status';
    container.setAttribute(
      'style',
      [
        'position:fixed',
        'bottom:16px',
        'right:16px',
        'z-index:2147483647',
        'display:flex',
        'align-items:center',
        'gap:8px',
        'padding:10px 14px',
        'border-radius:10px',
        'background:rgba(17,24,39,0.92)',
        'color:#f9fafb',
        'font:500 13px/1.3 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif',
        'box-shadow:0 8px 24px rgba(0,0,0,0.35)',
        'cursor:pointer',
        'max-width:340px',
      ].join(';')
    );

    const img = document.createElement('img');
    img.src = extBaseUrl ? `${extBaseUrl}icon/48.png` : '';
    img.alt = '';
    img.setAttribute('style', 'width:18px;height:18px;flex-shrink:0;');
    if (!img.src) img.style.display = 'none';

    const span = document.createElement('span');
    span.id = 'ff-smart-status-text';

    container.appendChild(img);
    container.appendChild(span);
    container.addEventListener('click', () => container.remove());
    document.body.appendChild(container);
  }

  const textNode = container.querySelector('#ff-smart-status-text');
  if (textNode) textNode.textContent = text;

  if (container._ffTimer) clearTimeout(container._ffTimer);
  container._ffTimer = setTimeout(() => {
    if (container.parentNode) container.remove();
  }, 5000);
}

async function tryAdLinkFlyFormSubmit(doc, currentHref) {
  const form = doc.querySelector('form#go-link');
  if (!form || !form.action) return null;

  let actionUrl;
  try {
    actionUrl = new URL(form.action, currentHref);
    const currentUrl = new URL(currentHref);
    if (actionUrl.origin !== currentUrl.origin) return null;
  } catch {
    return null;
  }

  // Only attempt if AdLinkFly hidden fields exist
  if (
    !form.querySelector(
      'input[name="_csrfToken"], input[name="ad_form_data"], input[name="_Token[fields]"]'
    )
  ) {
    return null;
  }

  try {
    const response = await fetch(actionUrl.href, {
      method: 'POST',
      headers: {
        'X-Requested-With': 'XMLHttpRequest',
        Accept: 'application/json, text/javascript, */*; q=0.01',
      },
      body: new FormData(form),
      credentials: 'same-origin',
    });
    if (!response.ok) return null;
    const data = await response.json();
    if (data && data.status === 'success' && typeof data.url === 'string') {
      return decodeCandidateUrl(data.url, currentHref, true);
    }
  } catch {
    // Fall back to regular button stepping
  }
  return null;
}

export function runGenericBypass(config = {}) {
  const {
    extBaseUrl = '',
    autoAdvance = true,
    showBadge = true,
    helpers = null,
  } = config;

  if (isExcludedHost(window.location.hostname)) return;

  const currentHref = window.location.href;
  let navigated = false;

  const navigateNow = (url, label) => {
    if (navigated) return;
    if (helpers && typeof helpers.isGoodLink === 'function' && !helpers.isGoodLink(url)) {
      return;
    }
    navigated = true;
    showStatusBadge(`FastForward: Bypassed (${label})`, extBaseUrl, showBadge);
    window.onbeforeunload = null;
    window.location.assign(url);
  };

  // Strategy 1: Strict safelink query parameter (works even before DOM finishes loading)
  const strictQuery = extractFromQueryParams(currentHref, {
    allowGenericParams: false,
  });
  if (strictQuery) {
    navigateNow(strictQuery.url, strictQuery.source);
    return;
  }

  let observer = null;
  let pollTimer = null;
  let cooldownTimer = null;
  let adLinkFlyAttempted = false;
  let confirmedSafelink = false;
  let pausedForCaptcha = false;
  let scrollTriggered = false;
  let clickCount = 0;
  let lastClickAt = 0;
  const maxClicks = 25;
  const clickCooldownMs = 1000;
  const sameLabelCooldownMs = 4500;
  const clickedElements = new WeakMap();

  const stop = () => {
    if (observer) {
      observer.disconnect();
      observer = null;
    }
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    if (cooldownTimer) {
      clearTimeout(cooldownTimer);
      cooldownTimer = null;
    }
  };

  const scheduleReevaluate = (delayMs) => {
    if (cooldownTimer || navigated) return;
    cooldownTimer = setTimeout(() => {
      cooldownTimer = null;
      evaluate();
    }, Math.max(50, delayMs));
  };

  const evaluate = async () => {
    if (navigated) {
      stop();
      return;
    }

    if (hasSensitiveForm(document)) {
      stop();
      return;
    }

    // Strategy 2: Meta-refresh external redirect
    const metaUrl = extractMetaRefreshUrl(document, currentHref);
    if (metaUrl) {
      navigateNow(metaUrl, 'meta-refresh');
      return;
    }

    // Strategy 3: WP Safelink / Base64 hidden form inputs
    const hiddenTarget = extractFromHiddenInputs(document, currentHref);
    if (hiddenTarget) {
      navigateNow(hiddenTarget.url, hiddenTarget.source);
      return;
    }

    // Detect whether this page is actually a safelink / multi-step shortener.
    // Once confirmed on this page load, keep tracking even if later steps hide
    // the timer element and only show "Generate Link" / "Continue".
    const detection = detectSafelinkSignals(document);
    if (detection.isSafelink) {
      confirmedSafelink = true;
    }
    if (!confirmedSafelink) return;

    // Strategy 4: Generic query params ONLY on detected safelink pages
    const genericQuery = extractFromQueryParams(currentHref, {
      allowGenericParams: true,
    });
    if (genericQuery) {
      navigateNow(genericQuery.url, genericQuery.source);
      return;
    }

    // Always halt before interacting if a CAPTCHA or anti-bot gate is present
    if (hasCaptchaOrBotCheck(document)) {
      if (!pausedForCaptcha) {
        pausedForCaptcha = true;
        showStatusBadge(
          'FastForward: Paused (CAPTCHA / human check detected)',
          extBaseUrl,
          showBadge
        );
      }
      return;
    }
    pausedForCaptcha = false;

    // Strategy 5: Direct target links & data attributes on safelink pages
    const directLink = extractDirectSafelink(document, currentHref);
    if (directLink) {
      navigateNow(directLink.url, directLink.source);
      return;
    }

    // Strategy 6: AdLinkFly instant form submit (single attempt)
    if (!adLinkFlyAttempted) {
      adLinkFlyAttempted = true;
      const adLinkUrl = await tryAdLinkFlyFormSubmit(document, currentHref);
      if (adLinkUrl) {
        navigateNow(adLinkUrl, 'adlinkfly');
        return;
      }
    }

    if (!autoAdvance || clickCount >= maxClicks) return;

    if (detection.hasScrollPrompt && !scrollTriggered) {
      scrollTriggered = true;
      try {
        window.dispatchEvent(new Event('scroll'));
      } catch {
        // Ignore
      }
    }

    // Strategy 7: Auto-advance multi-step buttons (Click to verify -> Continue -> Generate Link -> Get Link)
    const now = Date.now();
    const sinceLastClick = now - lastClickAt;
    if (lastClickAt > 0 && sinceLastClick < clickCooldownMs) {
      scheduleReevaluate(clickCooldownMs - sinceLastClick + 50);
      return;
    }

    const best = findBestSafelinkButton(document, window, clickedElements, {
      now,
      sameLabelCooldownMs,
    });
    if (!best) return;

    clickedElements.set(best.el, {
      label: best.label.toLowerCase(),
      href: getElementHref(best.el),
      clickedAt: now,
      wasReset: false,
    });
    lastClickAt = now;
    clickCount += 1;

    try {
      if (typeof best.el.scrollIntoView === 'function') {
        best.el.scrollIntoView({ behavior: 'auto', block: 'center' });
      }
    } catch {
      // Ignore scroll errors
    }

    showStatusBadge(
      `FastForward: Step ${clickCount} — "${best.label}"`,
      extBaseUrl,
      showBadge
    );
    best.el.click();
  };

  const start = () => {
    evaluate();
    if (navigated) return;

    observer = new MutationObserver(() => {
      evaluate();
    });
    if (document.documentElement) {
      observer.observe(document.documentElement, {
        childList: true,
        subtree: true,
        characterData: true,
        attributes: true,
        attributeFilter: [
          'disabled',
          'class',
          'style',
          'href',
          'aria-disabled',
          'hidden',
        ],
      });
    }

    pollTimer = setInterval(evaluate, 500);
    // Stop polling automatically after 5 minutes so idle tabs stay completely zero-overhead
    setTimeout(stop, 300000);
  };

  if (['interactive', 'complete'].includes(document.readyState)) {
    start();
  } else {
    let started = false;
    const onReady = () => {
      if (!started) {
        started = true;
        start();
      }
    };
    document.addEventListener('DOMContentLoaded', onReady);
    document.addEventListener('readystatechange', () => {
      if (['interactive', 'complete'].includes(document.readyState)) {
        onReady();
      }
    });
  }
}

export default runGenericBypass;
