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
