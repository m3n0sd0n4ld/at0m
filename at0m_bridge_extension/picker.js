(function () {
  if (window.__at0mPickerActive) return;
  window.__at0mPickerActive = true;

  const FIELD = window.__at0mPickerField;

  const banner = document.createElement("div");
  banner.id = "__at0m_banner";
  Object.assign(banner.style, {
    position:   "fixed", top: "0", left: "0", right: "0", zIndex: "2147483647",
    background: "#00D4FF", color: "#0D1117",
    fontFamily: "monospace", fontSize: "13px", fontWeight: "bold",
    padding:    "8px 16px", textAlign: "center",
    boxShadow:  "0 2px 12px rgba(0,0,0,0.5)",
    userSelect: "none",
  });
  const labels = {
    inputPath:    "PICK: click on the CHAT INPUT field — Esc to cancel",
    submitPath:   "PICK: click on the SEND / SUBMIT button — Esc to cancel",
    responsePath: "PICK: click on the LLM RESPONSE container — Esc to cancel",
  };
  banner.textContent = labels[FIELD] || "Click the target element — Esc to cancel";
  document.body.appendChild(banner);

  let highlighted = null;
  const origOutline  = { el: null, val: "" };

  function highlight(el) {
    if (highlighted) resetHighlight();
    highlighted          = el;
    origOutline.el       = el;
    origOutline.val      = el.style.outline;
    el.style.outline     = "2px solid #00D4FF";
    el.style.outlineOffset = "2px";
  }
  function resetHighlight() {
    if (highlighted) {
      highlighted.style.outline      = origOutline.val;
      highlighted.style.outlineOffset = "";
      highlighted = null;
    }
  }

  function buildSelector(el) {
    if (el.id) return "#" + CSS.escape(el.id);

    const parts = [];
    let   cur   = el;
    while (cur && cur !== document.body) {
      let part = cur.tagName.toLowerCase();

      const stable = ["data-testid","data-id","aria-label","name","role","placeholder"];
      for (const attr of stable) {
        if (cur.getAttribute(attr)) {
          part += `[${attr}="${CSS.escape(cur.getAttribute(attr))}"]`;
          parts.unshift(part);
          const sel = parts.join(" > ");
          if (document.querySelectorAll(sel).length === 1) return sel;
          break;
        }
      }

      const siblings = Array.from(cur.parentNode?.children || [])
        .filter(c => c.tagName === cur.tagName);
      if (siblings.length > 1) {
        part += `:nth-of-type(${siblings.indexOf(cur) + 1})`;
      }
      parts.unshift(part);

      const sel = parts.join(" > ");
      if (document.querySelectorAll(sel).length === 1) return sel;

      cur = cur.parentElement;
    }
    return parts.join(" > ");
  }

  function onMouseOver(e) {
    if (e.target === banner) return;
    e.stopPropagation();
    highlight(e.target);
  }

  function onClick(e) {
    if (e.target === banner) return;
    e.preventDefault();
    e.stopPropagation();

    const selector = buildSelector(e.target);
    cleanup();

    document.dispatchEvent(new CustomEvent("__at0m_picked", {
      detail: { action: "at0m_picked", field: FIELD, selector }
    }));

    const flash = document.createElement("div");
    Object.assign(flash.style, {
      position:   "fixed", top: "0", left: "0", right: "0", zIndex: "2147483647",
      background: "#10B981", color: "#fff",
      fontFamily: "monospace", fontSize: "13px", fontWeight: "bold",
      padding:    "8px 16px", textAlign: "center",
      transition: "opacity 0.5s",
    });
    flash.textContent = `✓ Saved: ${selector}`;
    document.body.appendChild(flash);
    setTimeout(() => { flash.style.opacity = "0"; }, 1000);
    setTimeout(() => flash.remove(), 1600);
  }

  function onKeyDown(e) {
    if (e.key === "Escape") {
      cleanup();
      document.dispatchEvent(new CustomEvent("__at0m_picked", {
        detail: { action: "at0m_pick_cancelled", field: FIELD }
      }));
    }
  }

  function cleanup() {
    resetHighlight();
    banner.remove();
    document.removeEventListener("mouseover", onMouseOver, true);
    document.removeEventListener("click",     onClick,     true);
    document.removeEventListener("keydown",   onKeyDown,   true);
    window.__at0mPickerActive = false;
  }

  document.addEventListener("mouseover", onMouseOver, true);
  document.addEventListener("click",     onClick,     true);
  document.addEventListener("keydown",   onKeyDown,   true);
})();