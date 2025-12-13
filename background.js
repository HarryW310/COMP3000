// PhishExplain - background/service worker (Manifest V3)

const cache = new Map(); // tabId -> { score, level, reasons, features, ts }

function clamp(n, a, b) {
  return Math.max(a, Math.min(b, n));
}

function hostnameFromUrl(url) {
  try { return new URL(url).hostname; } catch { return ""; }
}

function isHttps(url) {
  try { return new URL(url).protocol === "https:"; } catch { return false; }
}

function countChar(str, ch) {
  return (str.match(new RegExp(`\\${ch}`, "g")) || []).length;
}

function looksLikePunycode(host) {
  return host.includes("xn--");
}

function containsSuspiciousKeywords(url) {
  const kws = ["login", "verify", "secure", "account", "update", "password", "bank", "wallet", "confirm"];
  const lower = url.toLowerCase();
  return kws.filter(k => lower.includes(k));
}

/**
 * Heuristic + explainable scoring.
 * You can later replace/augment this with an interpretable ML model.
 */
function scorePage(input) {
  const { url, dom } = input;
  const reasons = [];
  const features = {};

  const host = hostnameFromUrl(url);
  const urlLen = url.length;
  const dots = countChar(host, ".");
  const hasAt = url.includes("@");
  const hasIp = /^[0-9.]+$/.test(host);
  const https = isHttps(url);
  const puny = looksLikePunycode(host);
  const keywordHits = containsSuspiciousKeywords(url);

  features.urlLen = urlLen;
  features.subdomainDots = dots;
  features.hasAt = hasAt;
  features.hasIpHost = hasIp;
  features.https = https;
  features.punycode = puny;
  features.keywordHits = keywordHits;

  // DOM features provided by content script (safe, shallow signals)
  const formCount = dom?.formCount ?? 0;
  const passwordFieldCount = dom?.passwordFieldCount ?? 0;
  const insecureFormActionCount = dom?.insecureFormActionCount ?? 0;
  const externalFormActionCount = dom?.externalFormActionCount ?? 0;
  const iframeCount = dom?.iframeCount ?? 0;
  const externalFavicon = dom?.externalFavicon ?? false;

  features.formCount = formCount;
  features.passwordFieldCount = passwordFieldCount;
  features.insecureFormActionCount = insecureFormActionCount;
  features.externalFormActionCount = externalFormActionCount;
  features.iframeCount = iframeCount;
  features.externalFavicon = externalFavicon;

  let score = 0;

  // URL heuristics
  if (urlLen >= 80) { score += 12; reasons.push(`Long URL (${urlLen} chars) can be used to hide deception.`); }
  if (urlLen >= 120) { score += 10; reasons.push(`Very long URL (${urlLen} chars) increases phishing likelihood.`); }

  if (hasAt) { score += 20; reasons.push(`URL contains '@' which is often used to obscure the real destination.`); }

  if (dots >= 4) { score += 10; reasons.push(`Many subdomains (${dots} dots) can be used to mimic trusted brands.`); }
  if (hasIp) { score += 20; reasons.push(`Hostname is an IP address, common in low-effort phishing setups.`); }

  if (!https) { score += 15; reasons.push(`Not using HTTPS; data may be sent insecurely.`); }

  if (puny) { score += 12; reasons.push(`Punycode/IDN hostname detected (possible look-alike domain).`); }

  if (keywordHits.length) {
    score += clamp(keywordHits.length * 3, 3, 12);
    reasons.push(`Suspicious keywords in URL: ${keywordHits.slice(0, 5).join(", ")}.`);
  }

  // DOM heuristics
  if (passwordFieldCount > 0) {
    score += 8;
    reasons.push(`Page contains password field(s) (${passwordFieldCount}). Be cautious where you type credentials.`);
  }

  if (insecureFormActionCount > 0) {
    score += 25;
    reasons.push(`Login/data form posts to a non-HTTPS endpoint (${insecureFormActionCount}).`);
  }

  if (externalFormActionCount > 0) {
    score += 18;
    reasons.push(`Form submits to a different domain (${externalFormActionCount}); could indicate credential harvesting.`);
  }

  if (externalFavicon) {
    score += 6;
    reasons.push(`The site loads its icon from a different domain. This is common on large, legitimate websites, but can also be seen on phishing pages when copying branding.`);
  }

  if (iframeCount >= 3) {
    score += 8;
    reasons.push(`Many iframes (${iframeCount}) can indicate embedded or obfuscated content.`);
  }

  score = clamp(score, 0, 100);

  let level = "SAFE";
  if (score >= 70) level = "DANGER";
  else if (score >= 40) level = "SUSPICIOUS";

  return { score, level, reasons, features };
}

async function setBadge(tabId, level, score) {
  const badgeText = level === "SAFE" ? "" : String(score);
  await chrome.action.setBadgeText({ tabId, text: badgeText });

  // MV3 supports setting badge color
  const color =
    level === "DANGER" ? "#b91c1c" :
    level === "SUSPICIOUS" ? "#b45309" :
    "#15803d";

  await chrome.action.setBadgeBackgroundColor({ tabId, color });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    if (msg?.type === "PHISHEXPLAIN_ANALYSE" && sender?.tab?.id != null) {
      const tabId = sender.tab.id;
      const result = scorePage(msg.payload);
      cache.set(tabId, { ...result, ts: Date.now() });
      await setBadge(tabId, result.level, result.score);
      sendResponse({ ok: true, result });
      return;
    }

    if (msg?.type === "PHISHEXPLAIN_GET_LAST" && msg?.tabId != null) {
      sendResponse({ ok: true, result: cache.get(msg.tabId) || null });
      return;
    }

    sendResponse({ ok: false });
  })();

  // Keep message channel open for async sendResponse
  return true;
});

// Clean cache when tabs close
chrome.tabs.onRemoved.addListener((tabId) => {
  cache.delete(tabId);
});