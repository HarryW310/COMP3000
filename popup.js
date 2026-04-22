async function getActiveTab() {
  const tabs = await chrome.tabs.query({
    active: true,
    currentWindow: true
  });

  return tabs[0];
}

function setStatusBadge(level) {
  const badge = document.getElementById("statusBadge");
  badge.textContent = level;

  if (level === "HIGH RISK") {
    badge.style.background = "#fee2e2";
    badge.style.color = "#991b1b";
  } else if (level === "SUSPICIOUS") {
    badge.style.background = "#ffedd5";
    badge.style.color = "#9a3412";
  } else if (level === "SAFE") {
    badge.style.background = "#dcfce7";
    badge.style.color = "#166534";
  } else {
    badge.style.background = "#e5e7eb";
    badge.style.color = "#374151";
  }
}

function setScore(score) {
  document.getElementById("scoreValue").textContent = score;
  document.getElementById("progressFill").style.width = `${score}%`;
}

function setReasons(reasons) {
  const list = document.getElementById("reasonsList");
  const emptyState = document.getElementById("emptyState");

  list.innerHTML = "";

  if (!reasons || reasons.length === 0) {
    emptyState.style.display = "block";
    return;
  }

  emptyState.style.display = "none";

  reasons.forEach((reason) => {
    const item = document.createElement("li");
    item.textContent = reason;
    list.appendChild(item);
  });
}

async function loadPopupData() {
  const tab = await getActiveTab();

  if (!tab || !tab.id) {
    setStatusBadge("UNKNOWN");
    setScore(0);
    setReasons(["This tab could not be analysed."]);
    return;
  }

  chrome.runtime.sendMessage(
    {
      type: "GET_RESULT",
      tabId: tab.id
    },
    (response) => {
      if (chrome.runtime.lastError || !response?.success || !response.result) {
        setStatusBadge("UNKNOWN");
        setScore(0);
        setReasons(["No analysis is available for this page yet."]);
        return;
      }

      setStatusBadge(response.result.level);
      setScore(response.result.score);
      setReasons(response.result.reasons);
    }
  );
}

loadPopupData();