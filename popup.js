function setStatus(level) {
  const el = document.getElementById("status");
  el.textContent = level;

  // simple styling by level
  if (level === "DANGER") el.style.background = "#fee2e2";
  else if (level === "SUSPICIOUS") el.style.background = "#ffedd5";
  else el.style.background = "#dcfce7";
}

function setScore(score) {
  document.getElementById("scoreValue").textContent = score;
  document.getElementById("barFill").style.width = `${score}%`;
}

function setReasons(reasons) {
  const list = document.getElementById("reasons");
  const noReasons = document.getElementById("noReasons");
  list.innerHTML = "";

  if (!reasons || reasons.length === 0) {
    noReasons.style.display = "block";
    return;
  }

  noReasons.style.display = "none";
  for (const r of reasons.slice(0, 8)) {
    const li = document.createElement("li");
    li.textContent = r;
    list.appendChild(li);
  }
}

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

(async () => {
  const tab = await getActiveTab();
  if (!tab?.id) return;

  chrome.runtime.sendMessage({ type: "PHISHEXPLAIN_GET_LAST", tabId: tab.id }, (res) => {
    const result = res?.result;

    if (!result) {
      setStatus("SAFE");
      setScore(0);
      setReasons([]);
      return;
    }

    setStatus(result.level);
    setScore(result.score);
    setReasons(result.reasons || []);
  });
})();
