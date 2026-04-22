function safeParseUrl(url) {
  try {
    return new URL(url);
  } catch (error) {
    return null;
  }
}

function collectDomFeatures() {
  const pageUrl = safeParseUrl(window.location.href);
  const pageHost = pageUrl?.hostname || "";

  const forms = Array.from(document.forms || []);
  const passwordFields = Array.from(document.querySelectorAll('input[type="password"]'));
  const iframes = Array.from(document.querySelectorAll("iframe"));

  let insecureFormActionCount = 0;
  let externalFormActionCount = 0;

  forms.forEach((form) => {
    const action = form.getAttribute("action");
    if (!action || !pageUrl) {
      return;
    }

    let actionUrl;
    try {
      actionUrl = new URL(action, pageUrl.href);
    } catch (error) {
      return;
    }

    if (actionUrl.protocol !== "https:") {
      insecureFormActionCount++;
    }

    if (actionUrl.hostname && actionUrl.hostname !== pageHost) {
      externalFormActionCount++;
    }
  });

  const iconElement =
    document.querySelector('link[rel="icon"]') ||
    document.querySelector('link[rel="shortcut icon"]');

  let externalFavicon = false;

  if (iconElement && pageUrl) {
    const href = iconElement.getAttribute("href");
    if (href) {
      try {
        const faviconUrl = new URL(href, pageUrl.href);
        if (faviconUrl.hostname && faviconUrl.hostname !== pageHost) {
          externalFavicon = true;
        }
      } catch (error) {
        // Ignore invalid favicon URLs
      }
    }
  }

  return {
    formCount: forms.length,
    passwordFieldCount: passwordFields.length,
    insecureFormActionCount,
    externalFormActionCount,
    iframeCount: iframes.length,
    externalFavicon
  };
}

function analyseCurrentPage() {
  const payload = {
    url: window.location.href,
    dom: collectDomFeatures()
  };

  chrome.runtime.sendMessage(
    {
      type: "ANALYSE_PAGE",
      payload
    },
    () => {
      // Silent handling is fine here for restricted pages.
      if (chrome.runtime.lastError) {
        console.debug("PhishExplain analysis skipped:", chrome.runtime.lastError.message);
      }
    }
  );
}

analyseCurrentPage();

let previousUrl = window.location.href;
setInterval(() => {
  if (window.location.href !== previousUrl) {
    previousUrl = window.location.href;
    analyseCurrentPage();
  }
}, 1000);