// PhishExplain - content script
// Extract shallow, privacy-preserving DOM features (no user input captured).

function safeUrl(u) {
  try { return new URL(u); } catch { return null; }
}

function getDomSignals() {
  const forms = Array.from(document.forms || []);
  const passwordFields = Array.from(document.querySelectorAll('input[type="password"]'));

  let insecureFormActionCount = 0;
  let externalFormActionCount = 0;

  const pageUrl = safeUrl(location.href);
  const pageHost = pageUrl?.hostname || "";

  for (const f of forms) {
    const action = f.getAttribute("action") || "";
    if (!action) continue;

    const actionUrl = safeUrl(action) || (pageUrl ? safeUrl(new URL(action, pageUrl).href) : null);
    if (!actionUrl) continue;

    if (actionUrl.protocol !== "https:") insecureFormActionCount++;
    if (actionUrl.hostname && pageHost && actionUrl.hostname !== pageHost) externalFormActionCount++;
  }

  // favicon check (very lightweight)
  const iconEl =
    document.querySelector('link[rel="icon"]') ||
    document.querySelector('link[rel="shortcut icon"]');

  let externalFavicon = false;
  if (iconEl) {
    const href = iconEl.getAttribute("href") || "";
    const iconUrl = safeUrl(href) || (pageUrl ? safeUrl(new URL(href, pageUrl).href) : null);
    if (iconUrl && pageHost && iconUrl.hostname && iconUrl.hostname !== pageHost) {
      externalFavicon = true;
    }
  }

  const iframes = document.querySelectorAll("iframe");

  return {
    formCount: forms.length,
    passwordFieldCount: passwordFields.length,
    insecureFormActionCount,
    externalFormActionCount,
    iframeCount: iframes.length,
    externalFavicon
  };
}

function analyse() {
  const payload = {
    url: location.href,
    dom: getDomSignals()
  };

  chrome.runtime.sendMessage({ type: "PHISHEXPLAIN_ANALYSE", payload }, (res) => {
    // ignore errors (e.g., restricted chrome:// pages)
    void res;
  });
}

// run once after load
analyse();

// also re-run after SPA navigation changes (basic)
let lastHref = location.href;
setInterval(() => {
  if (location.href !== lastHref) {
    lastHref = location.href;
    analyse();
  }
}, 1000);