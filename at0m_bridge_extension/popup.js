const $  = id => document.getElementById(id);
const dot        = $("dot");
const connBadge  = $("connBadge");
const toggleBtn  = $("toggleBtn");
const testBtn    = $("testBtn");
const autoBtn    = $("autoBtn");
const logEl      = $("log");
const inputPath  = $("inputPath");
const submitPath = $("submitPath");
const responsePath = $("responsePath");
const delayMs    = $("delayMs");

let isActive = false;

function addLog(msg, cls = "") {
  if (logEl.textContent.includes("— idle —")) logEl.innerHTML = "";
  const ts   = new Date().toLocaleTimeString([], { hour12: false });
  const line = document.createElement("div");
  if (cls) line.className = cls;
  line.textContent = `[${ts}] ${msg}`;
  logEl.appendChild(line);
  while (logEl.children.length > 60) logEl.removeChild(logEl.firstChild);
  logEl.scrollTop = logEl.scrollHeight;
}

function readConfig() {
  return {
    inputPath:    inputPath.value.trim(),
    submitPath:   submitPath.value.trim(),
    responsePath: responsePath.value.trim(),
    delay:        Math.max(0, parseInt(delayMs.value, 10) || 0),
  };
}

function applyConfig(cfg) {
  inputPath.value    = cfg.inputPath    || "";
  submitPath.value   = cfg.submitPath   || "";
  responsePath.value = cfg.responsePath || "";
  delayMs.value      = cfg.delay ?? 0;
}

function saveConfig() {
  chrome.runtime.sendMessage({ action: "at0m_save_config", config: readConfig() });
}

function loadConfig() {
  chrome.storage.local.get(["at0m_config"], d => {
    if (d.at0m_config) applyConfig(d.at0m_config);
  });
}

function setActive(val) {
  isActive = val;
  if (val) {
    toggleBtn.textContent = "■  Stop Bridge";
    toggleBtn.className   = "btn btn-danger";
    dot.className         = "dot on";
  } else {
    toggleBtn.textContent = "▶  Start Bridge";
    toggleBtn.className   = "btn btn-primary";
    dot.className         = "dot";
  }
}

toggleBtn.addEventListener("click", () => {
  if (!isActive) {
    saveConfig();
    chrome.runtime.sendMessage({ action: "at0m_start" }, r => {
      if (r?.ok) { setActive(true); addLog("Bridge started."); }
      else        addLog("Error: " + (r?.error || "unknown"), "l-err");
    });
  } else {
    chrome.runtime.sendMessage({ action: "at0m_stop" }, () => {
      setActive(false); addLog("Bridge stopped.", "l-warn");
    });
  }
});

testBtn.addEventListener("click", () => {
  testBtn.disabled = true;
  testBtn.textContent = "…";
  chrome.runtime.sendMessage({ action: "at0m_test" }, r => {
    testBtn.disabled = false;
    testBtn.textContent = "⚡ Test";
    if (r?.ok && !r.data?.error) {
      connBadge.className   = "ok";
      connBadge.textContent = "● online";
      const total = r.data?.total ?? "?";
      addLog(`Burp OK — ${total} payloads ready.`, "l-done");
    } else {
      connBadge.className   = "err";
      connBadge.textContent = "✗ offline";
      addLog("Burp not reachable on :1337", "l-err");
    }
  });
});

autoBtn.addEventListener("click", () => {
  autoBtn.disabled = true;
  const orig = autoBtn.textContent;
  autoBtn.textContent = "…";
  chrome.runtime.sendMessage({ action: "at0m_autodetect" }, r => {
    autoBtn.disabled = false;
    autoBtn.textContent = orig;
    if (r?.ok) {
      loadConfig();
      const hasSubmit = r.selectors?.submitPath;
      addLog(`Auto-map: input ✓${hasSubmit ? " + send button ✓" : " (Enter fallback)"}`, "l-done");
    } else {
      addLog("Auto-map failed: " + (r?.error || "unknown"), "l-err");
    }
  });
});

document.querySelectorAll(".btn-pick").forEach(btn => {
  btn.addEventListener("click", async () => {
    const field = btn.dataset.field;

    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (!tab) { addLog("No active tab found.", "l-err"); return; }

    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files:  ["picker_relay.js"],
      world:  "ISOLATED"
    });
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: (f) => { window.__at0mPickerField = f; },
      args:  [field],
      world: "MAIN"
    });
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files:  ["picker.js"],
      world:  "MAIN"
    });

    addLog(`Picker active → click the ${field.replace("Path","")} element on the page.`);
    window.close();
  });
});

chrome.runtime.onMessage.addListener(msg => {
  const map = { running: "", done: "l-done", error: "l-err", warn: "l-warn",
                result: "l-ok", idle: "", picked: "l-ok" };

  if (msg.type === "picked") {
    loadConfig();
    addLog(`✓ ${msg.field.replace("Path","")} selector set: ${msg.selector}`, "l-done");
    return;
  }

  if (msg.type && msg.msg) {
    addLog(msg.msg, map[msg.type] || "");
    if (msg.type === "done" || msg.type === "idle") setActive(false);
    if (msg.type === "error")  dot.className = "dot err";
    if (msg.type === "running") dot.className = "dot on";
  }
});

[inputPath, submitPath, responsePath, delayMs].forEach(el =>
  el.addEventListener("blur", saveConfig)
);

loadConfig();
chrome.runtime.sendMessage({ action: "at0m_get_status" }, r => {
  if (r?.polling) setActive(true);
});