const resultsCache = new Map();

/**
 * Clamp a number between min and max.
 */
function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

/**
 * Safely parse a URL.
 */
function parseUrl(url) {
  try {
    return new URL(url);
  } catch (error) {
    return null;
  }
}

/**
 * Count occurrences of a character in a string.
 */
function countOccurrences(text, character) {
  return (text.match(new RegExp(`\\${character}`, "g")) || []).length;
}

/**
 * Check if a hostname is an IP address.
 */
function isIpAddress(hostname) {
  return /^[0-9.]+$/.test(hostname);
}

/**
 * Detect suspicious keywords in a URL.
 */
function getSuspiciousKeywords(url) {
  const keywords = [
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "password",
    "bank",
    "wallet",
    "confirm"
  ];

  const lowerUrl = url.toLowerCase();
  return keywords.filter(keyword => lowerUrl.includes(keyword));
}

/**
 * Produce a risk score and explanations.
 */
function analysePage(payload) {
  const { url, dom } = payload;
  const reasons = [];
  const parsed = parseUrl(url);

  if (!parsed) {
    return {
      score: 0,
      level: "UNKNOWN",
      reasons: ["The page URL could not be analysed."],
      features: {}
    };
  }

  const features = {
    urlLength: url.length,
    hasAtSymbol: url.includes("@"),
    subdomainDots: countOccurrences(parsed.hostname, "."),
    usesHttps: parsed.protocol === "https:",
    usesIpAddress: isIpAddress(parsed.hostname),
    suspiciousKeywords: getSuspiciousKeywords(url),
    punycode: parsed.hostname.includes("xn--"),
    formCount: dom?.formCount || 0,
    passwordFieldCount: dom?.passwordFieldCount || 0,
    insecureFormActionCount: dom?.insecureFormActionCount || 0,
    externalFormActionCount: dom?.externalFormActionCount || 0,
    iframeCount: dom?.iframeCount || 0,
    externalFavicon: dom?.externalFavicon || false
  };

  let score = 0;

  if (features.urlLength >= 80) {
    score += 10;
    reasons.push(`The URL is unusually long (${features.urlLength} characters), which can sometimes be used to hide deceptive content.`);
  }

  if (features.urlLength >= 120) {
    score += 8;
    reasons.push("The URL is very long, which may make it harder for users to judge whether the site is legitimate.");
  }

  if (features.hasAtSymbol) {
    score += 20;
    reasons.push("The URL contains an '@' symbol, which can be used to disguise the true destination of a link.");
  }

  if (features.subdomainDots >= 4) {
    score += 10;
    reasons.push("The domain contains many subdomains, which can sometimes be used to imitate trusted services.");
  }

  if (features.usesIpAddress) {
    score += 20;
    reasons.push("The site uses an IP address instead of a standard domain name, which is uncommon for legitimate services.");
  }

  if (!features.usesHttps) {
    score += 15;
    reasons.push("The page is not using HTTPS, so information entered on the site may not be protected in transit.");
  }

  if (features.punycode) {
    score += 12;
    reasons.push("The domain uses punycode formatting, which can sometimes be associated with look-alike domains.");
  }

  if (features.suspiciousKeywords.length > 0) {
    score += clamp(features.suspiciousKeywords.length * 3, 3, 12);
    reasons.push(`The URL contains security-related keywords such as: ${features.suspiciousKeywords.join(", ")}.`);
  }

  if (features.passwordFieldCount > 0) {
    score += 8;
    reasons.push(`The page contains ${features.passwordFieldCount} password field(s), so it may be attempting to collect login details.`);
  }

  if (features.insecureFormActionCount > 0) {
    score += 25;
    reasons.push("At least one form submits data through a non-HTTPS connection, which creates a significant security risk.");
  }

  if (features.externalFormActionCount > 0) {
    score += 18;
    reasons.push("At least one form submits data to a different domain, which may indicate credential harvesting.");
  }

  if (features.iframeCount >= 3) {
    score += 8;
    reasons.push(`The page contains multiple iframes (${features.iframeCount}), which can sometimes be used to hide or embed suspicious content.`);
  }

  if (features.externalFavicon) {
    score += 6;
    reasons.push("The site loads its icon from a different domain. This is common on some legitimate websites, but it can also appear on phishing pages that reuse branding.");
  }

  score = clamp(score, 0, 100);

  let level = "SAFE";
  if (score >= 60) {
    level = "HIGH RISK";
  } else if (score >= 30) {
    level = "SUSPICIOUS";
  }

  if (reasons.length === 0) {
    reasons.push("No significant phishing indicators were detected on this page.");
  }

  return { score, level, reasons, features };
}

/**
 * Update badge colour and text.
 */
async function updateBadge(tabId, level, score) {
  let color = "#15803d";
  let text = "";

  if (level === "SUSPICIOUS") {
    color = "#d97706";
    text = String(score);
  } else if (level === "HIGH RISK") {
    color = "#b91c1c";
    text = String(score);
  }

  await chrome.action.setBadgeText({ tabId, text });
  await chrome.action.setBadgeBackgroundColor({ tabId, color });
}

/**
 * Save analysis to cache and local storage.
 */
async function saveResult(tabId, url, result) {
  const data = {
    url,
    score: result.score,
    level: result.level,
    reasons: result.reasons,
    features: result.features,
    timestamp: new Date().toISOString()
  };

  resultsCache.set(tabId, data);

  await chrome.storage.local.set({
    [`result_${tabId}`]: data
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    if (message?.type === "ANALYSE_PAGE" && sender?.tab?.id != null) {
      const tabId = sender.tab.id;
      const result = analysePage(message.payload);

      await saveResult(tabId, message.payload.url, result);
      await updateBadge(tabId, result.level, result.score);

      sendResponse({ success: true, result });
      return;
    }

    if (message?.type === "GET_RESULT" && message?.tabId != null) {
      const cached = resultsCache.get(message.tabId);

      if (cached) {
        sendResponse({ success: true, result: cached });
        return;
      }

      const stored = await chrome.storage.local.get(`result_${message.tabId}`);
      sendResponse({
        success: true,
        result: stored[`result_${message.tabId}`] || null
      });
      return;
    }

    sendResponse({ success: false, error: "Unknown message type." });
  })();

  return true;
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  resultsCache.delete(tabId);
  await chrome.storage.local.remove(`result_${tabId}`);
});