const bypasses = [/- bypasses -/];
const script_src = new URL(document.currentScript.src);
const ext_base_URL = script_src.searchParams.get('ext_base_URL');
const generic_bypass = script_src.searchParams.get('generic_bypass') !== '0';
const auto_advance = script_src.searchParams.get('auto_advance') !== '0';
const status_badge = script_src.searchParams.get('status_badge') !== '0';

function matchingBypass(bypasses) {
  for (const [key] of Object.entries(bypasses)) {
    if (key.charAt(0) === '/' && key.charAt(key.length - 1) === '/') {
      let pattern = new RegExp(key.substring(1, key.length - 1));
      if (pattern.test(location.href)) {
        return key;
      }
    } else if (key === location.host) {
      return key;
    }
  }
  return null;
}

const matchedKey = matchingBypass(bypasses);
if (matchedKey) {
  const bypass_url = bypasses[matchedKey];

  import(ext_base_URL.concat(bypass_url)).then(({ default: bypass }) => {
    import(ext_base_URL.concat('helpers/dom.js')).then(
      ({ default: helpers }) => {
        const bps = new bypass();
        bps.set_helpers(helpers);
        console.log(`ensure_dom: ${bps.ensure_dom}`);
        if (bps.ensure_dom) {
          let executed = false;
          document.addEventListener('readystatechange', () => {
            if (
              ['interactive', 'complete'].includes(document.readyState) &&
              !executed
            ) {
              executed = true;
              bps.execute();
            }
          });
          document.addEventListener('DOMContentLoaded', () => {
            if (!executed) {
              executed = true;
              bps.execute();
            }
          });
        } else {
          bps.execute();
        }
      }
    );
  });
} else if (generic_bypass) {
  import(ext_base_URL.concat('helpers/generic_bypass.js')).then(
    ({ default: runGenericBypass }) => {
      import(ext_base_URL.concat('helpers/dom.js')).then(
        ({ default: helpers }) => {
          runGenericBypass({
            extBaseUrl: ext_base_URL,
            autoAdvance: auto_advance,
            showBadge: status_badge,
            helpers,
          });
        }
      );
    }
  );
}
