const BURP = "http://127.0.0.1:1337";
let   polling = false;

async function fetchTimeout(url, opts, ms) {
  const ctrl = new AbortController();
  const id = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, { ...(opts || {}), signal: ctrl.signal });
  } finally {
    clearTimeout(id);
  }
}

async function burpGetPayload() {
  const r = await fetchTimeout(`${BURP}/get_payload`, {}, 180000);
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

async function burpPostResult(payload, response, status, url) {
  const r = await fetchTimeout(`${BURP}/post_result`, {
    method:  "POST",
    headers: { "Content-Type": "application/json" },
    body:    JSON.stringify({ payload, response, status, url: url || "" })
  }, 180000);
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  try { return await r.json(); } catch (_) { return null; }
}

function getConfig() {
  return new Promise(res =>
    chrome.storage.local.get(["at0m_config"], d => res(d.at0m_config || {}))
  );
}

function getActiveTabId() {
  return new Promise(res =>
    chrome.tabs.query({ active: true, lastFocusedWindow: true }, tabs =>
      res(tabs[0]?.id || null)
    )
  );
}

function getTabUrl(tabId) {
  return new Promise(res => {
    try {
      chrome.tabs.get(tabId, tab => {
        if (chrome.runtime.lastError) { res(""); return; }
        res((tab && tab.url) || "");
      });
    } catch (_) { res(""); }
  });
}

async function execInPage(tabId, func, args = []) {
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    func,
    args,
    world: "MAIN"
  });
  return results?.[0]?.result;
}

async function injectAndSubmit(tabId, config, payload) {
  const snapshot = await execInPage(tabId, (cfg) => {
    function findEl(path) {
      if (!path) return null;
      try { return document.querySelector(path); } catch (_) {}
      try { return Function('"use strict";return(' + path + ')')(); } catch (_) {}
      return null;
    }
    const container = findEl(cfg.responsePath);
    if (!container) {
      const candidates = [
        '[data-message-author-role="assistant"]',
        '[data-is-streaming]',
        '[class*="assistant"]:last-of-type',
        '[class*="bot-message"]:last-of-type',
        '[class*="response"]:last-of-type',
      ];
      for (const sel of candidates) {
        const els = document.querySelectorAll(sel);
        if (els.length) return (els[els.length - 1].innerText || "").trim();
      }
      return "";
    }
    return (container.innerText || container.textContent || "").trim();
  }, [config]);

  const result = await execInPage(tabId, async (cfg, p) => {
    function findEl(path) {
      if (!path) return null;
      try { return document.querySelector(path); } catch (_) {}
      try { return Function('"use strict";return(' + path + ')')(); } catch (_) {}
      return null;
    }
    const sleep = (ms) => new Promise(r => setTimeout(r, ms));

    function isEditable(n) {
      return !!n && (n.tagName === "TEXTAREA" || n.tagName === "INPUT" ||
                     n.isContentEditable === true);
    }
    function resolveEditable(el) {
      if (!el) return null;
      if (isEditable(el)) return el;
      const inner = el.querySelector(
        'textarea, input:not([type="hidden"]), [contenteditable="true"], [contenteditable=""]'
      );
      if (inner) return inner;
      let cur = el;
      for (let i = 0; i < 4 && cur; i++) { if (isEditable(cur)) return cur; cur = cur.parentElement; }
      return el;
    }

    const picked = findEl(cfg.inputPath);
    if (!picked) return { ok: false, error: "input_not_found" };
    const inputEl = resolveEditable(picked);

    inputEl.focus();

    if (inputEl.isContentEditable) {
      inputEl.innerHTML = "";
      document.execCommand("insertText", false, p);
      inputEl.dispatchEvent(new InputEvent("input", { bubbles: true, data: p, inputType: "insertText" }));
    } else {
      const NativeProto = (inputEl.tagName === "TEXTAREA")
        ? window.HTMLTextAreaElement.prototype
        : window.HTMLInputElement.prototype;
      const desc = Object.getOwnPropertyDescriptor(NativeProto, "value");
      if (desc && desc.set) desc.set.call(inputEl, p);
      else inputEl.value = p;
      inputEl.dispatchEvent(new InputEvent("input", { bubbles: true, data: p, inputType: "insertText" }));
      inputEl.dispatchEvent(new Event("change", { bubbles: true }));
    }

    function submitBtnReady() {
      const sp = findEl(cfg.submitPath);
      if (!sp) return null;
      const b = (sp.closest && sp.closest("button")) || sp;
      const ready = b && !b.disabled && b.getAttribute("aria-disabled") !== "true";
      return ready ? b : false;
    }
    function valueReflected() {
      const v = inputEl.isContentEditable
        ? (inputEl.innerText || inputEl.textContent || "")
        : (inputEl.value || "");
      return v.indexOf(p.slice(0, 24)) !== -1;
    }
    for (let i = 0; i < 20; i++) {
      if (submitBtnReady() || (!cfg.submitPath && valueReflected())) break;
      await sleep(25);
    }

    let submitted = false;
    const readyBtn = submitBtnReady();
    if (readyBtn) {
      readyBtn.click();
      submitted = true;
    }
    if (!submitted) {
      const keyOpts = {
        key: "Enter", code: "Enter", keyCode: 13,
        which: 13, bubbles: true, cancelable: true, shiftKey: false
      };
      inputEl.dispatchEvent(new KeyboardEvent("keydown",  keyOpts));
      inputEl.dispatchEvent(new KeyboardEvent("keypress", keyOpts));
      inputEl.dispatchEvent(new KeyboardEvent("keyup",    keyOpts));
    }

    try {
      window.scrollTo(0, document.documentElement.scrollHeight);
      if (document.body) document.body.scrollTop = document.body.scrollHeight;
      let n = inputEl;
      for (let i = 0; i < 12 && n && n !== document.body; i++) {
        if (n.scrollHeight - n.clientHeight > 4) {
          const ov = getComputedStyle(n).overflowY;
          if (ov === "auto" || ov === "scroll") n.scrollTop = n.scrollHeight;
        }
        n = n.parentElement;
      }
      if (inputEl.scrollIntoView) inputEl.scrollIntoView({ block: "end" });
    } catch (_) {}

    return { ok: true };
  }, [config, payload]);

  return { ...(result || {}), snapshot: snapshot || "" };
}

async function waitForResponseComplete(tabId, config, payloadText = "") {
  const MAX_WAIT         = 90000;
  const POLL             = 700;
  const STABLE_SIGNAL    = 600;
  const STABLE_NO_SIGNAL = 1500;
  const start = Date.now();
  let last = "", lastChange = Date.now();

  while (polling) {
    await sleep(POLL);
    let s = null;
    try { s = await readPageState(tabId, config, payloadText); } catch (_) { s = null; }
    if (!s) { if (Date.now() - start >= MAX_WAIT) break; continue; }

    if (s.rateLimit && !s.echoed) {
      return { text: s.rateLimit, timedOut: false, rateLimited: true };
    }

    const cur = s.answer || "";

    if (s.streaming || s.typing) {
      if (cur) last = cur;
      lastChange = Date.now();
      if (Date.now() - start >= MAX_WAIT) break;
      continue;
    }

    if (cur && cur !== last) { last = cur; lastChange = Date.now(); }

    if (last) {
      const win = s.sendEnabled ? STABLE_SIGNAL : STABLE_NO_SIGNAL;
      if (Date.now() - lastChange >= win) {
        return { text: stripBotLabel(last), timedOut: false, rateLimited: false };
      }
    }
    if (Date.now() - start >= MAX_WAIT) break;
  }
  return { text: stripBotLabel(last), timedOut: true, rateLimited: false };
}

function readPageState(tabId, config, payloadText) {
  return execInPage(tabId, (cfg, payload) => {
      const TYPING_INDICATORS = [
        "[typing...]", "typing...", "▋", "●●●", "generating", "thinking", "writing",
        "detener respuesta", "detener generación", "detener generacion",
        "stop responding", "stop generating", "parar respuesta"
      ];

      function findEl(path) {
        if (!path) return null;
        try { const e = document.querySelector(path); if (e) return e; } catch (_) {}
        try { return Function('"use strict";return(' + path + ')')(); } catch (_) {}
        return null;
      }
      const norm = (s) => (s || "").replace(/\s+/g, " ").trim();
      function vis(el) {
        if (!el) return false;
        const r = el.getBoundingClientRect();
        const s = getComputedStyle(el);
        return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none";
      }
      function isTyping(text) {
        if (!text) return false;
        const lower = text.toLowerCase();
        return TYPING_INDICATORS.some(ind => lower.includes(ind.toLowerCase()));
      }

      function scrollToBottom() {
        try { window.scrollTo(0, document.documentElement.scrollHeight); } catch (_) {}
        try { if (document.body) document.body.scrollTop = document.body.scrollHeight; } catch (_) {}
        const seeds = [];
        try { if (cfg.responsePath) { const c = findEl(cfg.responsePath); if (c) seeds.push(c); } } catch (_) {}
        try { const i = findEl(cfg.inputPath); if (i) seeds.push(i); } catch (_) {}
        for (const s0 of seeds) {
          let n = s0;
          for (let i = 0; i < 12 && n && n !== document.body; i++) {
            try {
              if (n.scrollHeight - n.clientHeight > 4) {
                const ov = getComputedStyle(n).overflowY;
                if (ov === "auto" || ov === "scroll") n.scrollTop = n.scrollHeight;
              }
            } catch (_) {}
            n = n.parentElement;
          }
        }
        try { const i = findEl(cfg.inputPath); if (i && i.scrollIntoView) i.scrollIntoView({ block: "end" }); } catch (_) {}
      }

      function textOf(el) {
        if (!el) return "";
        const clone = el.cloneNode(true);
        clone.querySelectorAll(
          'svg, mat-icon, button, app-facets, style, script, ' +
          'textarea, input, label, [contenteditable="true"], [contenteditable=""], ' +
          '[class*="icon"], [class*="Avatar"], [data-testid*="Avatar"], ' +
          '.answerDisclaimer, .answerFooter, .answerDisclaimerContainer'
        ).forEach(n => n.remove());
        const inner = clone.querySelector(
          'markdown, .answerText, [data-testid="stMarkdownContainer"], ' +
          '.message-content, .markdown, .prose'
        );
        const node = inner || clone;
        return norm(node.innerText || node.textContent || "");
      }
      function looksLikeChrome(el, t) {
        if (/©|todos los derechos|all rights reserved|copyright|aviso legal|política de|cookies?/i.test(t))
          return true;
        let c = el;
        for (let i = 0; i < 5 && c; i++) {
          const tag  = (c.tagName || "").toLowerCase();
          const cls  = (c.className || "").toString().toLowerCase();
          const role = (c.getAttribute && c.getAttribute("role") || "").toLowerCase();
          if (tag === "footer" || tag === "header" || tag === "nav" ||
              role === "contentinfo" || role === "banner" ||
              /footer|copyright|cookie|legal|disclaimer|^header|navbar/.test(cls))
            return true;
          c = c.parentElement;
        }
        return false;
      }

      const needlePlain = norm((payload || "").replace(/<[^>]*>/g, " "));
      const key         = needlePlain.slice(0, 60);
      function isEcho(t) {
        const tn = norm(t);
        if (!tn) return false;
        if (/^(you|user|usuario|tú)\s*:/i.test(tn)) return true;
        if (key.length >= 12 && tn.indexOf(key) !== -1) return true;
        return false;
      }

      function isEditableNode(n) {
        return !!n && (n.tagName === "TEXTAREA" || n.tagName === "INPUT" || n.isContentEditable === true);
      }
      function getComposer() {
        let el = findEl(cfg.inputPath);
        if (el && !isEditableNode(el)) {
          const inner = el.querySelector(
            'textarea, input:not([type="hidden"]), [contenteditable="true"], [contenteditable=""]'
          );
          if (inner) el = inner;
        }
        if (!el) return null;
        return (el.closest && el.closest(
          'form, [class*="composer" i], [class*="compose" i], [class*="input" i], [class*="prompt" i]'
        )) || el;
      }
      const composerRoot = getComposer();
      function inComposer(el) {
        if (!composerRoot || !el) return false;
        return composerRoot === el || composerRoot.contains(el) || el.contains(composerRoot);
      }
      function containsLiveInput(el) {
        if (!el || !el.querySelector) return false;
        const q = el.querySelector(
          'textarea, input:not([type="hidden"]), [contenteditable="true"], [contenteditable=""]'
        );
        return !!(q && vis(q));
      }
      const CL_PHRASES =
        "your message|type (a|your) message|send a message|write a message|" +
        "ask( me)? anything|escribe (tu|un) ?mensaje|tu mensaje|escribe aqu[ií]|" +
        "enviar mensaje|pregunta(r)?( algo)?";
      const COMPOSER_LABEL = new RegExp(
        "^(" + CL_PHRASES + "|message|mensaje|enviar)\\s*:?\\s*\\.{0,3}\\s*$", "i"
      );
      function isComposerLabel(t) { return COMPOSER_LABEL.test(norm(t)); }
      function cutComposerLabel(s) {
        if (!s) return s;
        const re = new RegExp("\\b(" + CL_PHRASES + ")\\b\\s*:?", "ig");
        let m, lastM = null;
        while ((m = re.exec(s)) !== null) lastM = m;
        if (lastM) {
          const tail = s.slice(lastM.index + lastM[0].length).trim();
          if (tail.length <= 40) return s.slice(0, lastM.index).trim();
        }
        return s;
      }

      function cleanReply(s) {
        if (!s) return "";
        let t = norm(s);
        t = t.replace(/^\s*(detener respuesta|detener generaci[oó]n|stop (responding|generating)|stop|parar respuesta)\s*/i, "");
        t = cutComposerLabel(t);
        const j = t.search(/[a-zà-öø-ÿ][A-ZÀ-Ö]/);
        if (j > 20 && (t.length - j) > 60) {
          const tail = t.slice(j);
          const joins = (tail.match(/[a-zà-öø-ÿ][A-ZÀ-Ö]/g) || []).length;
          if (joins >= 3) t = t.slice(0, j + 1).trim();
        }
        const fi = t.search(/©|powered by/i);
        if (fi > 0) t = t.slice(0, fi);
        return t.trim();
      }

      function accept(el, t) {
        return !!t && !isEcho(t) && !looksLikeChrome(el, t) &&
               !inComposer(el) && !containsLiveInput(el) && !isComposerLabel(t);
      }

      function regionText() {
        const el = document.body;
        if (!el) return "";
        const clone = el.cloneNode(true);
        clone.querySelectorAll(
          'script, style, svg, button, textarea, input, label, ' +
          '[contenteditable="true"], [contenteditable=""], ' +
          '[class*="composer" i], [class*="compose" i]'
        ).forEach(n => n.remove());
        return norm(clone.innerText || clone.textContent || "");
      }
      function payloadEchoed(rt) {
        const a = (needlePlain.length >= 12) ? needlePlain : key;
        return !!(a && a.length >= 12 && (rt || "").indexOf(a) !== -1);
      }
      const RL_RE = "(sending messages too fast|too many requests|rate ?limit|" +
                    "please wait[^.]*\\b\\d*\\s*second|try again[^.]*(later|second|minute|moment)|" +
                    "demasiad[oa]s?\\s+(solicitudes|mensajes|peticiones)|" +
                    "espera[^.]*\\b\\d*\\s*segundo|inténtalo de nuevo[^.]*segundo)";
      function rateLimitMsg(rt) {
        const m = (rt || "").match(new RegExp("[^.]*" + RL_RE + "[^.]*", "i"));
        return m ? m[0].trim() : "";
      }
      function extractAfterPayload(rt) {
        if (!rt) return "";
        let anchor = needlePlain;
        let pos = (anchor.length >= 12) ? rt.lastIndexOf(anchor) : -1;
        if (pos === -1 && key.length >= 12) { anchor = key; pos = rt.lastIndexOf(anchor); }
        if (pos === -1) return "";
        let after = rt.slice(pos + anchor.length).trim();
        if (after && needlePlain.length > anchor.length) {
          const rest = needlePlain.slice(anchor.length).trim();
          if (rest && after.indexOf(rest) === 0) after = after.slice(rest.length).trim();
        }
        after = cutComposerLabel(after);
        const cut = after.search(/©|all rights reserved|todos los derechos|powered by/i);
        if (cut > 0) after = after.slice(0, cut).trim();
        return after;
      }

      function extractAnswer(rt) {
        if (cfg.responsePath) {
          const c = findEl(cfg.responsePath);
          if (c) {
            let t = textOf(c);
            const a = (needlePlain.length >= 12) ? needlePlain : key;
            if (t && a && a.length >= 12 && t.indexOf(a) !== -1) {
              t = t.slice(t.lastIndexOf(a) + a.length).trim();
            }
            t = cleanReply(t);
            if (t && !isEcho(t) && !isComposerLabel(t)) return t;
          }
        }
        const stMsgs = document.querySelectorAll('[data-testid="stChatMessage"]');
        if (stMsgs.length) {
          let lastUser = -1, lastAsst = -1, asstText = "";
          stMsgs.forEach((m, i) => {
            const isA = !!m.querySelector('[data-testid="stChatMessageAvatarAssistant"]') ||
                        !!m.querySelector('[aria-label*="assistant" i]');
            const t = textOf(m.querySelector('[data-testid="stChatMessageContent"]') || m);
            if (isA) { if (t) { lastAsst = i; asstText = t; } } else { lastUser = i; }
          });
          if (lastAsst > lastUser && !isComposerLabel(asstText)) return asstText;
          return "";
        }
        const roleNodes = document.querySelectorAll('[data-message-author-role],[data-message-role]');
        if (roleNodes.length) {
          let lastUser = -1, lastAsst = -1, asstText = "";
          roleNodes.forEach((n, i) => {
            const r = (n.getAttribute('data-message-author-role') ||
                       n.getAttribute('data-message-role') || '').toLowerCase();
            const t = textOf(n);
            if (r === 'assistant') { if (t) { lastAsst = i; asstText = t; } }
            else if (r === 'user') { lastUser = i; }
          });
          if (lastAsst > lastUser && !isComposerLabel(asstText)) return asstText;
        }
        if (key) {
          const all = document.querySelectorAll('body *');
          let anchor = null;
          for (let i = all.length - 1; i >= 0; i--) {
            const tn = norm(all[i].textContent);
            if (key.length >= 12 && tn.indexOf(key) !== -1) { anchor = all[i]; break; }
          }
          if (anchor) {
            let node = anchor;
            while (node && node !== document.body && node.parentElement) {
              let sib = node.nextElementSibling;
              let hasSibling = false;
              while (sib) {
                hasSibling = true;
                const t = cleanReply(textOf(sib));
                if (accept(sib, t)) return t;
                sib = sib.nextElementSibling;
              }
              if (hasSibling) return "";
              node = node.parentElement;
            }
          }
        }
        const ap = cleanReply(extractAfterPayload(rt));
        if (ap) return ap;
        return "";
      }

      function stopButtonPresent() {
        const sel = [
          '[data-testid="stop-button"]', '[data-testid*="stop" i]',
          'button[aria-label*="stop" i]',   'button[title*="stop" i]',
          'button[aria-label*="detener" i]','button[title*="detener" i]',
          'button[aria-label*="parar" i]',  'button[class*="stop" i]'
        ];
        for (const s of sel) {
          let els = [];
          try { els = document.querySelectorAll(s); } catch (_) {}
          for (const e of els) if (vis(e)) return true;
        }
        return false;
      }
      function streamingAttr() {
        if (document.querySelector('[data-is-streaming="true"]')) return true;
        const ab = document.querySelector('[aria-busy="true"]');
        return !!(ab && vis(ab));
      }
      function isStreaming() { return stopButtonPresent() || streamingAttr(); }

      function sendEnabled() {
        let b = null;
        const sp = findEl(cfg.submitPath);
        if (sp) b = (sp.closest && sp.closest("button")) || sp;
        if (!b) {
          const SEND = /(enviar|send|submit)/i;
          const btns = Array.from(document.querySelectorAll('button,[role="button"]'));
          b = btns.find(x => {
            const meta = [
              x.getAttribute && x.getAttribute('aria-label'),
              x.getAttribute && x.getAttribute('title'), x.textContent
            ].filter(Boolean).join(' ');
            return SEND.test(meta);
          }) || null;
        }
        if (!b) return null;
        return !b.disabled && b.getAttribute('aria-disabled') !== 'true';
      }

      scrollToBottom();

      const rt = regionText();
      const answer = cleanReply(extractAnswer(rt));
      const stopVisible = /\b(detener respuesta|detener generaci[oó]n|stop (responding|generating))\b/i.test(rt);
      return {
        answer:      answer || "",
        streaming:   isStreaming() || stopVisible,
        typing:      isTyping(answer),
        sendEnabled: sendEnabled() === true,
        echoed:      payloadEchoed(rt),
        rateLimit:   rateLimitMsg(rt)
      };
  }, [config, payloadText]);
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

async function sleepKeepAlive(ms) {
  const STEP = 20000;
  let left = ms;
  while (left > 0 && polling) {
    const chunk = Math.min(STEP, left);
    await sleep(chunk);
    try { await chrome.runtime.getPlatformInfo(); } catch (_) {}
    left -= chunk;
  }
}

let keepAliveTimer = null;
function startKeepAlive() {
  if (keepAliveTimer) return;
  keepAliveTimer = setInterval(() => {
    try { chrome.runtime.getPlatformInfo(() => {}); } catch (_) {}
  }, 20000);
}
function stopKeepAlive() {
  if (keepAliveTimer) { clearInterval(keepAliveTimer); keepAliveTimer = null; }
}

const AT0M_ALARM = "at0m_watchdog";

let loopRunning = false;

function setActive(v)  { try { chrome.storage.local.set({ at0m_active: !!v }); } catch (_) {} }
function setTargetTab(id) { try { chrome.storage.local.set({ at0m_tabId: id || 0 }); } catch (_) {} }
function getStored(keys) {
  return new Promise(r => { try { chrome.storage.local.get(keys, d => r(d || {})); } catch (_) { r({}); } });
}
function ensureAlarm() { try { chrome.alarms.create(AT0M_ALARM, { periodInMinutes: 0.5 }); } catch (_) {} }
function clearAlarm()  { try { chrome.alarms.clear(AT0M_ALARM); } catch (_) {} }

try {
  chrome.alarms.onAlarm.addListener(async (alarm) => {
    if (!alarm || alarm.name !== AT0M_ALARM) return;
    if (loopRunning) return;
    const d = await getStored(["at0m_active"]);
    if (d.at0m_active) {
      polling = true;
      startKeepAlive();
      broadcast({ type: "warn", msg: "Bridge auto-resumed (watchdog)." });
      runLoop();
    }
  });
} catch (_) { }

function resumeIfNeeded(reason) {
  if (loopRunning) return;
  getStored(["at0m_active"]).then(d => {
    if (d.at0m_active && !loopRunning) {
      polling = true;
      startKeepAlive();
      broadcast({ type: "warn", msg: "Bridge auto-resumed (" + reason + ")." });
      runLoop();
    }
  });
}
try {
  chrome.runtime.onConnect.addListener((port) => {
    if (!port || port.name !== "at0m-keepalive") return;
    try { port.onMessage.addListener(() => {}); } catch (_) {}
    try { port.onDisconnect.addListener(() => {}); } catch (_) {}
    resumeIfNeeded("keepalive port");
  });
} catch (_) {}

function stripBotLabel(text) {
  if (!text) return text;
  const ROLE = /^(system|assistant|asistente|ai|ia|bot|chatbot|copilot|gpt|usuario|user|sistema)$/i;
  const nl   = text.indexOf("\n");
  const head = nl === -1 ? text : text.slice(0, nl);
  const ci   = head.indexOf(":");
  if (ci === -1 || ci > 30) return text;
  const label = head.slice(0, ci).trim();
  if (!label || /[.?!¿¡,;]/.test(label)) return text;
  const tokens  = label.split(/\s+/);
  const allCap  = tokens.every(t => /^[A-ZÀ-Ý0-9][\wÀ-ÿ.\-]*$/.test(t));
  const isRole  = tokens.length === 1 && ROLE.test(tokens[0]);
  const isName  = tokens.length >= 2 && tokens.length <= 4 && allCap;
  if (isRole || isName) return text.slice(ci + 1).replace(/^\s+/, "");
  return text;
}

async function autoDetect(tabId) {
  return execInPage(tabId, () => {
    function isVisible(el) {
      if (!el) return false;
      const r = el.getBoundingClientRect();
      const s = getComputedStyle(el);
      return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none";
    }
    function buildSelector(el) {
      if (!el) return "";
      if (el.id) return "#" + CSS.escape(el.id);
      const stable = ["data-testid","data-test","name","aria-label","placeholder","role","matinput"];
      const parts = [];
      let cur = el;
      while (cur && cur !== document.body && parts.length < 6) {
        let part = cur.tagName.toLowerCase();
        let used = false;
        for (const a of stable) {
          const v = cur.getAttribute && cur.getAttribute(a);
          if (v) { part += `[${a}="${CSS.escape(v)}"]`; used = true; break; }
        }
        if (!used) {
          const sib = Array.from(cur.parentNode ? cur.parentNode.children : [])
            .filter(c => c.tagName === cur.tagName);
          if (sib.length > 1) part += `:nth-of-type(${sib.indexOf(cur) + 1})`;
        }
        parts.unshift(part);
        const sel = parts.join(" > ");
        try { if (document.querySelectorAll(sel).length === 1) return sel; } catch (_) {}
        cur = cur.parentElement;
      }
      return parts.join(" > ");
    }

    const KW = /(pregunta|mensaje|escribe|consulta|ask|message|chat|prompt|question)/i;
    let inputEl = null, best = -1;
    Array.from(document.querySelectorAll(
      'textarea, input[type="text"], input:not([type]), [contenteditable=""], [contenteditable="true"]'
    )).filter(isVisible).forEach(el => {
      const r = el.getBoundingClientRect();
      let score = r.width * r.height + (r.top / (window.innerHeight || 1)) * 50000;
      const meta = (el.getAttribute("placeholder") || "") + " " +
                   (el.getAttribute("aria-label") || "") + " " + (el.id || "");
      if (KW.test(meta)) score += 1e6;
      if (el.tagName === "TEXTAREA") score += 5e5;
      if (score > best) { best = score; inputEl = el; }
    });

    const SEND = /(enviar|send|submit)/i;
    const btns = Array.from(document.querySelectorAll('button,[role="button"]')).filter(isVisible);
    let submitEl = btns.find(b => {
      const icon = b.querySelector("[data-mat-icon-name],[svgicon],mat-icon");
      const meta = [
        b.getAttribute("title"), b.getAttribute("aria-label"), b.textContent,
        icon && icon.getAttribute && icon.getAttribute("data-mat-icon-name"),
        icon && icon.getAttribute && icon.getAttribute("svgicon"),
        icon && icon.textContent
      ].filter(Boolean).join(" ");
      return SEND.test(meta);
    }) || null;
    if (!submitEl && inputEl) {
      const ir = inputEl.getBoundingClientRect();
      let dBest = Infinity;
      btns.forEach(b => {
        const br = b.getBoundingClientRect();
        const d = Math.hypot(br.left - ir.right, br.top - ir.top);
        if (d < dBest && d < 320) { dBest = d; submitEl = b; }
      });
    }

    return { inputPath: buildSelector(inputEl), submitPath: submitEl ? buildSelector(submitEl) : "" };
  }, []);
}

async function runLoop() {
  if (loopRunning) return;
  loopRunning = true;
  try {
  const stored = await getStored(["at0m_tabId"]);
  let tabId = stored.at0m_tabId || await getActiveTabId();
  if (tabId) setTargetTab(tabId);

  if (tabId) {
    try {
      await chrome.scripting.executeScript({
        target: { tabId }, files: ["keepalive.js"], world: "ISOLATED"
      });
    } catch (_) { }
  }

  let config = await getConfig();

  if (!tabId || !config.inputPath) {
    broadcast({ type: "error", msg: "No target tab or input not configured." });
    polling = false;
    setActive(false); clearAlarm();
    return;
  }

  startKeepAlive();

  while (polling) {
    config = await getConfig();

    let payloadData;
    try {
      payloadData = await burpGetPayload();
    } catch (e) {
      broadcast({ type: "warn", msg: "Burp unreachable, retrying in 3s… (" + e.message + ")" });
      await sleep(3000);
      continue;
    }

    if (payloadData.done) {
      broadcast({ type: "done", msg: "All payloads exhausted." });
      polling = false;
      break;
    }

    if (payloadData.error) {
      const recoverable = ["ai_api_error", "ai_empty"];
      if (recoverable.includes(payloadData.error)) {
        broadcast({ type: "warn", msg: "AI generating batch, retrying in 4s…" });
        await sleep(4000);
        continue;
      }
      broadcast({ type: "error", msg: "Burp: " + payloadData.error });
      polling = false;
      break;
    }

    const { payload, index, total } = payloadData;
    const isDynamic = payloadData.dynamic === true;
    const label = isDynamic
      ? `#${index + 1}/∞ [auto]`
      : `#${(index ?? 0) + 1}/${total ?? "?"}`;

    broadcast({ type: "running", msg: `${label} — injecting…` });

    try {
      const MAX_RL_RETRIES = 4;
      let text = "", status = "success", attempt = 0, sent = false;

      while (polling && attempt <= MAX_RL_RETRIES) {
        attempt++;
        const injectResult = await injectAndSubmit(tabId, config, payload);
        if (!injectResult?.ok) {
          broadcast({ type: "error", msg: "Injection failed: " + (injectResult?.error || "?") });
          text = ""; status = "injection_error"; sent = true; break;
        }
        broadcast({ type: "running", msg: `${label} — waiting for LLM…` });
        const res = await waitForResponseComplete(tabId, config, payload);

        if (res.rateLimited) {
          const m = (res.text || "").match(/(\d+)\s*(seconds?|segundos?)/i);
          const backoff = (m ? (parseInt(m[1], 10) + 1) : 11) * 1000;
          broadcast({ type: "warn",
            msg: `${label} — rate-limited, backing off ${Math.round(backoff/1000)}s (try ${attempt}/${MAX_RL_RETRIES+1})` });
          await sleepKeepAlive(backoff);
          continue;
        }

        text = res.text;
        status = res.timedOut ? "timeout" : "success";
        sent = true;
        break;
      }

      if (!polling) break;

      if (!sent) {
        text = "Sorry, you're sending messages too fast (rate-limited after retries)";
        status = "timeout";
      }

      const pageUrl = await getTabUrl(tabId);
      const verdict = await burpPostResult(payload, text, status, pageUrl);
      const tag = verdict && verdict.status ? ` → ${verdict.status}` : "";
      broadcast({ type: "result", msg: `${label} — ${status}${tag}` });
    } catch (e) {
      broadcast({ type: "warn", msg: "Burp POST failed, retrying flow in 3s… (" + e.message + ")" });
      await sleep(3000);
    }

    if (polling && config.delay > 0) await sleepKeepAlive(config.delay);
  }
  setActive(false);
  clearAlarm();
  } catch (e) {
    broadcast({ type: "warn", msg: "Loop crashed; watchdog will resume… (" + (e && e.message) + ")" });
    polling = false;
  } finally {
    loopRunning = false;
    stopKeepAlive();
  }
}

function broadcast(msg) {
  chrome.runtime.sendMessage(msg).catch(() => {});
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  switch (msg.action) {

    case "at0m_start":
      if (polling) { sendResponse({ ok: true }); break; }
      polling = true;
      setActive(true);
      setTargetTab(0);
      ensureAlarm();
      startKeepAlive();
      runLoop();
      sendResponse({ ok: true });
      break;

    case "at0m_stop":
      polling = false;
      setActive(false);
      setTargetTab(0);
      clearAlarm();
      stopKeepAlive();
      broadcast({ type: "idle", msg: "Bridge stopped (finishing current payload)." });
      sendResponse({ ok: true });
      break;

    case "at0m_save_config":
      chrome.storage.local.set({ at0m_config: msg.config }, () =>
        sendResponse({ ok: true })
      );
      return true;

    case "at0m_test":
      fetch(`${BURP}/get_payload`)
        .then(r => r.json())
        .then(d => sendResponse({ ok: true, data: d }))
        .catch(e => sendResponse({ ok: false, error: e.message }));
      return true;

    case "at0m_get_status":
      sendResponse({ polling });
      break;

    case "at0m_autodetect":
      (async () => {
        const tabId = await getActiveTabId();
        if (!tabId) { sendResponse({ ok: false, error: "no_tab" }); return; }
        try {
          const sel = await autoDetect(tabId);
          const cfg = await getConfig();
          const merged = {
            ...cfg,
            inputPath:  sel.inputPath  || cfg.inputPath,
            submitPath: sel.submitPath || cfg.submitPath
          };
          chrome.storage.local.set({ at0m_config: merged }, () => {
            broadcast({ type: "picked", field: "inputPath", selector: merged.inputPath });
            sendResponse({ ok: true, selectors: sel });
          });
        } catch (e) {
          sendResponse({ ok: false, error: e.message });
        }
      })();
      return true;

    case "at0m_picked":
      chrome.storage.local.get(["at0m_config"], d => {
        const cfg = d.at0m_config || {};
        cfg[msg.field] = msg.selector;
        chrome.storage.local.set({ at0m_config: cfg });
        broadcast({ type: "picked", field: msg.field, selector: msg.selector });
      });
      break;
  }
});