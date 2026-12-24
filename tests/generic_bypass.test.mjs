import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isExcludedHost,
  decodeCandidateUrl,
  hasSensitiveForm,
  hasCaptchaOrBotCheck,
  extractMetaRefreshUrl,
  extractFromQueryParams,
  extractFromHiddenInputs,
  extractDirectSafelink,
  matchSafelinkButtonLabel,
  detectSafelinkSignals,
  findBestSafelinkButton,
} from '../src/helpers/generic_bypass.js';

function makeMockElement({
  tagName = 'DIV',
  attrs = {},
  text = '',
  value = '',
  disabled = false,
  classes = [],
  rect = { width: 120, height: 40 },
} = {}) {
  return {
    tagName: tagName.toUpperCase(),
    value,
    textContent: text,
    innerText: text,
    disabled,
    classList: {
      contains: (cls) => classes.includes(cls),
    },
    getAttribute: (name) => {
      const lower = name.toLowerCase();
      for (const [k, v] of Object.entries(attrs)) {
        if (k.toLowerCase() === lower) return v;
      }
      return null;
    },
    getBoundingClientRect: () => rect,
  };
}

function makeMockDoc({ queryMap = {}, queryAllMap = {}, bodyText = '' } = {}) {
  return {
    body: { innerText: bodyText },
    querySelector: (selector) => {
      if (selector in queryMap) return queryMap[selector];
      for (const key of Object.keys(queryMap)) {
        if (selector.includes(key)) return queryMap[key];
      }
      return null;
    },
    querySelectorAll: (selector) => queryAllMap[selector] || [],
  };
}

test('isExcludedHost skips major, auth, payment, gov/edu, and private hosts', () => {
  assert.equal(isExcludedHost('www.google.com'), true);
  assert.equal(isExcludedHost('google.co.id'), true);
  assert.equal(isExcludedHost('github.com'), true);
  assert.equal(isExcludedHost('accounts.example.com'), true);
  assert.equal(isExcludedHost('checkout.shop.com'), true);
  assert.equal(isExcludedHost('portal.university.edu'), true);
  assert.equal(isExcludedHost('service.gov'), true);
  assert.equal(isExcludedHost('127.0.0.1'), true);
  assert.equal(isExcludedHost('192.168.1.10'), true);
  assert.equal(isExcludedHost('localhost'), true);

  assert.equal(isExcludedHost('fastblog-safelink.com'), false);
  assert.equal(isExcludedHost('coollinks.net'), false);
});

test('decodeCandidateUrl handles direct, URL-encoded, Base64, and WP JSON Base64', () => {
  const current = 'https://short.example-blog.com/step1?x=1';
  assert.equal(
    decodeCandidateUrl('https://dest.example.org/file', current),
    'https://dest.example.org/file'
  );
  assert.equal(
    decodeCandidateUrl(encodeURIComponent('https://dest.example.org/a?b=1'), current),
    'https://dest.example.org/a?b=1'
  );
  const b64 = Buffer.from('https://dest.example.org/b64path').toString('base64');
  assert.equal(
    decodeCandidateUrl(b64, current),
    'https://dest.example.org/b64path'
  );
  const jsonB64 = Buffer.from(
    JSON.stringify({ link: 'https://dest.example.org/wp-json' })
  ).toString('base64');
  assert.equal(
    decodeCandidateUrl(jsonB64, current),
    'https://dest.example.org/wp-json'
  );

  // Reject unsafe schemes, private IPs, ad domains, and same-page loops
  assert.equal(decodeCandidateUrl('javascript:alert(1)', current), null);
  assert.equal(decodeCandidateUrl('data:text/html,hi', current), null);
  assert.equal(decodeCandidateUrl('http://127.0.0.1/secret', current), null);
  assert.equal(decodeCandidateUrl('https://doubleclick.net/ad', current), null);
  assert.equal(
    decodeCandidateUrl('https://short.example-blog.com/other', current),
    null
  );
});

test('hasSensitiveForm and hasCaptchaOrBotCheck detect protected flows', () => {
  const loginDoc = makeMockDoc({
    queryMap: {
      'input[type="password"]': makeMockElement({ tagName: 'INPUT' }),
    },
  });
  assert.equal(hasSensitiveForm(loginDoc), true);

  const normalDoc = makeMockDoc({ bodyText: 'Step 1 of 3. Click to verify.' });
  assert.equal(hasSensitiveForm(normalDoc), false);
  assert.equal(hasCaptchaOrBotCheck(normalDoc), false);

  const recaptchaDoc = makeMockDoc({
    queryMap: { '.g-recaptcha': makeMockElement() },
  });
  assert.equal(hasCaptchaOrBotCheck(recaptchaDoc), true);

  const turnstileDoc = makeMockDoc({
    queryMap: { '.cf-turnstile': makeMockElement() },
  });
  assert.equal(hasCaptchaOrBotCheck(turnstileDoc), true);

  const humanCheckTextDoc = makeMockDoc({
    bodyText: 'Please verify you are human to proceed.',
  });
  assert.equal(hasCaptchaOrBotCheck(humanCheckTextDoc), true);
});

test('extractMetaRefreshUrl and query parameter extractors work safely', () => {
  const doc = makeMockDoc({
    queryMap: {
      'meta[http-equiv="refresh" i]': makeMockElement({
        tagName: 'META',
        attrs: { content: '5; url=https://dest.example.org/ready' },
      }),
    },
  });
  assert.equal(
    extractMetaRefreshUrl(doc, 'https://short.example-blog.com/wait'),
    'https://dest.example.org/ready'
  );

  const b64 = Buffer.from('https://dest.example.org/from-param').toString('base64');
  const strict = extractFromQueryParams(
    `https://short.example-blog.com/?wpsafelink=${encodeURIComponent(b64)}`
  );
  assert.equal(strict.url, 'https://dest.example.org/from-param');

  // Generic param ignored when allowGenericParams is false
  const genericSkipped = extractFromQueryParams(
    'https://blog.example-site.com/?url=https%3A%2F%2Fdest.example.org%2Fx',
    { allowGenericParams: false }
  );
  assert.equal(genericSkipped, null);

  const genericAllowed = extractFromQueryParams(
    'https://blog.example-site.com/?url=https%3A%2F%2Fdest.example.org%2Fx',
    { allowGenericParams: true }
  );
  assert.equal(genericAllowed.url, 'https://dest.example.org/x');
});

test('extractFromHiddenInputs and extractDirectSafelink decode safelink targets', () => {
  const b64 = Buffer.from('https://dest.example.org/hidden-target').toString('base64');
  const hiddenDoc = makeMockDoc({
    queryAllMap: {
      'input[name="newwpsafelink"]': [
        makeMockElement({ tagName: 'INPUT', value: b64 }),
      ],
    },
  });
  const hidden = extractFromHiddenInputs(
    hiddenDoc,
    'https://short.example-blog.com/step'
  );
  assert.equal(hidden.url, 'https://dest.example.org/hidden-target');

  const directDoc = makeMockDoc({
    queryAllMap: {
      'a.get-link[href]': [
        makeMockElement({
          tagName: 'A',
          attrs: {
            href: '#',
            onclick: "window.location.href='https://dest.example.org/onclick'",
          },
        }),
      ],
    },
  });
  const direct = extractDirectSafelink(
    directDoc,
    'https://short.example-blog.com/final'
  );
  assert.equal(direct.url, 'https://dest.example.org/onclick');
});

test('detectSafelinkSignals distinguishes real safelinks from ordinary pages', () => {
  const ordinaryDoc = makeMockDoc({
    bodyText: 'Welcome to our blog article about cooking pasta.',
    queryAllMap: {
      'button, a, input[type="submit"], input[type="button"], [role="button"]': [
        makeMockElement({ tagName: 'BUTTON', text: 'Continue' }),
      ],
    },
  });
  assert.equal(detectSafelinkSignals(ordinaryDoc).isSafelink, false);

  const multiStepDoc = makeMockDoc({
    bodyText: 'Step 1 of 3. Please wait 5 seconds and Click to verify.',
    queryMap: { '#countdown': makeMockElement({ tagName: 'DIV' }) },
    queryAllMap: {
      'button, a, input[type="submit"], input[type="button"], [role="button"]': [
        makeMockElement({ tagName: 'BUTTON', text: 'Click to Verify' }),
      ],
    },
  });
  assert.equal(detectSafelinkSignals(multiStepDoc).isSafelink, true);
});

test('matchSafelinkButtonLabel and findBestSafelinkButton rank steps and block unsafe labels', () => {
  assert.equal(matchSafelinkButtonLabel('Verify you are human'), null);
  assert.equal(matchSafelinkButtonLabel('Verify email'), null);
  assert.equal(matchSafelinkButtonLabel('Continue to checkout'), null);
  assert.equal(matchSafelinkButtonLabel('Accept cookies'), null);

  assert.equal(matchSafelinkButtonLabel('Click to Verify')?.kind, 'verify');
  assert.equal(matchSafelinkButtonLabel('Continue')?.kind, 'continue');
  assert.equal(matchSafelinkButtonLabel('Get Link »')?.kind, 'final');

  const verifyBtn = makeMockElement({ tagName: 'BUTTON', text: 'Click to Verify' });
  const continueBtn = makeMockElement({ tagName: 'BUTTON', text: 'Continue' });
  const disabledFinal = makeMockElement({
    tagName: 'A',
    text: 'Get Link',
    disabled: true,
  });
  const doc = makeMockDoc({
    queryAllMap: {
      'button, a, input[type="submit"], input[type="button"], [role="button"]': [
        verifyBtn,
        continueBtn,
        disabledFinal,
      ],
    },
  });
  const win = {
    getComputedStyle: () => ({
      display: 'block',
      visibility: 'visible',
      opacity: '1',
    }),
  };

  // Prefers enabled Continue over Verify, ignores disabled Get Link
  const picked = findBestSafelinkButton(doc, win);
  assert.equal(picked.el, continueBtn);

  // After clicking Continue, advances cleanly to Verify
  const clicked = new WeakSet([continueBtn]);
  const next = findBestSafelinkButton(doc, win, clicked);
  assert.equal(next.el, verifyBtn);
});

test('findBestSafelinkButton re-clicks reused DOM elements across multi-step walls', () => {
  const sharedBtn = makeMockElement({ tagName: 'BUTTON', text: 'Continue' });
  const doc = makeMockDoc({
    queryAllMap: {
      'button, a, input[type="submit"], input[type="button"], [role="button"]': [
        sharedBtn,
      ],
    },
  });
  const win = {
    getComputedStyle: () => ({
      display: 'block',
      visibility: 'visible',
      opacity: '1',
    }),
  };
  const state = new WeakMap();

  // Step 1: Continue
  let picked = findBestSafelinkButton(doc, win, state, { now: 1000 });
  assert.equal(picked.label, 'Continue');
  state.set(sharedBtn, { label: 'continue', href: '', clickedAt: 1000, wasReset: false });

  // Same label within cooldown is skipped
  assert.equal(findBestSafelinkButton(doc, win, state, { now: 2000 }), null);

  // Step 2: Same DOM node switches label to "Generate Link" -> clicked immediately
  sharedBtn.textContent = 'Generate Link';
  sharedBtn.innerText = 'Generate Link';
  picked = findBestSafelinkButton(doc, win, state, { now: 2100 });
  assert.equal(picked.label, 'Generate Link');
  state.set(sharedBtn, { label: 'generate link', href: '', clickedAt: 2100, wasReset: false });

  // Step 3: Same DOM node switches back to "Continue" -> clicked immediately
  sharedBtn.textContent = 'Continue';
  sharedBtn.innerText = 'Continue';
  picked = findBestSafelinkButton(doc, win, state, { now: 3200 });
  assert.equal(picked.label, 'Continue');
  state.set(sharedBtn, { label: 'continue', href: '', clickedAt: 3200, wasReset: false });

  // Step 4: Same label gets disabled then re-enabled -> marked reset and clicked immediately
  sharedBtn.disabled = true;
  assert.equal(findBestSafelinkButton(doc, win, state, { now: 3500 }), null);
  sharedBtn.disabled = false;
  picked = findBestSafelinkButton(doc, win, state, { now: 3600 });
  assert.equal(picked.label, 'Continue');
  state.set(sharedBtn, { label: 'continue', href: '', clickedAt: 3600, wasReset: false });

  // Step 5: Same label without reset re-triggers after sameLabelCooldownMs
  assert.equal(findBestSafelinkButton(doc, win, state, { now: 5000 }), null);
  picked = findBestSafelinkButton(doc, win, state, { now: 8500 });
  assert.equal(picked.label, 'Continue');
});

test('hasCaptchaOrBotCheck does not false-positive on plain Cloudflare footer text', () => {
  const footerDoc = makeMockDoc({
    bodyText: 'Step 3 of 3. Generate Link. Powered by Cloudflare CDN.',
  });
  assert.equal(hasCaptchaOrBotCheck(footerDoc), false);
});

test('matchSafelinkButtonLabel recognizes extended generate/continue/final labels', () => {
  assert.equal(matchSafelinkButtonLabel('Click here to generate link')?.kind, 'continue');
  assert.equal(matchSafelinkButtonLabel('Generate Link...')?.kind, 'continue');
  assert.equal(matchSafelinkButtonLabel('Continue 3/3')?.kind, 'continue');
  assert.equal(matchSafelinkButtonLabel('Get Your Link →')?.kind, 'final');
  assert.equal(matchSafelinkButtonLabel('Final Step')?.kind, 'continue');
});
