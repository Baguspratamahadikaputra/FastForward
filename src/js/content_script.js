const brws = typeof browser !== 'undefined' ? browser : chrome;

// ffclipboard keys are namespaced by the browser-verified tab id from
// background.js (sender.tab.id) so unrelated tabs cannot read or poison
// another tab's in-flight ffclipboard state.
const ffClipboardTabId = brws.runtime.sendMessage({ type: 'getTabId' });
async function ffClipboardKey(key) {
  const tabId = await ffClipboardTabId;
  return `${tabId}:${key}`;
}

async function getOptions() {
  return new Promise((resolve) => {
    brws.storage.local.get('options').then((result) => {
      resolve(result.options);
    });
  });
}

function getExtBaseURL() {
  return brws.runtime.getURL('/');
}

async function injectScript() {
  let options = await getOptions();
  if (
    options &&
    options.whitelist &&
    matchDomains(window.location.hostname, options.whitelist)
  ) {
    console.log('FastForward: Site whitelisted');
    return;
  }
  const genericBypass = !options || options.optionGenericBypass !== false;
  const autoAdvance = !options || options.optionAutoAdvanceSteps !== false;
  const statusBadge = !options || options.optionShowStatusBadge !== false;
  let script = document.createElement('script');
  script.src =
    brws.runtime.getURL('injection_script.js') +
    '?' +
    new URLSearchParams({
      ext_base_URL: getExtBaseURL(),
      generic_bypass: genericBypass ? '1' : '0',
      auto_advance: autoAdvance ? '1' : '0',
      status_badge: statusBadge ? '1' : '0',
    }); //pass base url & flags to injection script https://stackoverflow.com/a/9517879
  script.onload = function () {
    script.remove();
  };
  (document.head || document.documentElement).appendChild(script);
}

//ff + first 10 characters of SHA256 of fastforward to prevent collisions
document.addEventListener('ff53054c0e13_crowdQuery', async (event) => {
  let data = event.detail;
  const response = await chrome.runtime.sendMessage({
    type: 'crowdQuery',
    detail: data,
  });
  console.log(response);
  document.dispatchEvent(
    new CustomEvent('ff53054c0e13_crowdResponse', { detail: response })
  );
});

function matchDomains(inputString, domains) {
  let domainList = domains.split('\n');
  for (let rawDomain of domainList) {
    let domain = rawDomain.trim();
    if (!domain) continue;
    let escaped = domain.replace(/[.+?^${}()|[\]\\]/g, '\\$&');
    let regex = new RegExp('^' + escaped.replace(/\*/g, '[^.]+') + '$');
    if (regex.test(inputString)) {
      return true;
    }
  }
  return false;
}

document.addEventListener('ff53054c0e13_crowdContribute', (event) => {
  let data = event.detail;
  chrome.runtime.sendMessage({
    type: 'crowdContribute',
    detail: data,
  });
});
document.addEventListener('ff53054c0e13_followAndContribute', (event) => {
  let data = event.detail;
  chrome.runtime.sendMessage({
    type: 'followAndContribute',
    detail: data,
  });
});

async function onFFClipboardSet(event) {
  if (!event.detail || typeof event.detail.key !== 'string') return;
  const { key, value } = event.detail;
  const scopedKey = await ffClipboardKey(key);
  chrome.storage.local.get('ffclipboard', (result) => {
    const ffclipboard = result.ffclipboard || {};
    ffclipboard[scopedKey] = value;
    chrome.storage.local.set({ ffclipboard });
  });
}

async function onFFClipboardGet(event) {
  if (!event.detail || typeof event.detail.key !== 'string') return;
  const { key } = event.detail;
  const scopedKey = await ffClipboardKey(key);
  chrome.storage.local.get('ffclipboard', (result) => {
    const value = result.ffclipboard ? result.ffclipboard[scopedKey] : undefined;
    const responseEvent = new CustomEvent('ff53054c0e13_ffclipboardResponse', {
      detail: { key, value },
    });
    document.dispatchEvent(responseEvent);
  });
}

async function onFFClipboardClear(event) {
  if (!event.detail || typeof event.detail.key !== 'string') return;
  const { key } = event.detail;
  const scopedKey = await ffClipboardKey(key);
  chrome.storage.local.get('ffclipboard', (result) => {
    if (result.ffclipboard) {
      delete result.ffclipboard[scopedKey];
      chrome.storage.local.set({ ffclipboard: result.ffclipboard });
    }
  });
}

injectScript();
document.addEventListener('ff53054c0e13_ffclipboardSet', onFFClipboardSet);
document.addEventListener('ff53054c0e13_ffclipboardGet', onFFClipboardGet);
document.addEventListener('ff53054c0e13_ffclipboardClear', onFFClipboardClear);
