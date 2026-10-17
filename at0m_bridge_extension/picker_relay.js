(function () {
  if (window.__at0mRelayActive) return;
  window.__at0mRelayActive = true;

  document.addEventListener("__at0m_picked", (e) => {
    const detail = e.detail;
    if (!detail?.action) return;
    chrome.runtime.sendMessage(detail);
  });
})();