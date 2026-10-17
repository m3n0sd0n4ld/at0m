(function () {
  if (window.__at0mKeepAlive) return;
  window.__at0mKeepAlive = true;

  const PING_MS    = 5000;
  const RECONN_MS  = 1000;

  function connect() {
    let port;
    try {
      port = chrome.runtime.connect({ name: "at0m-keepalive" });
    } catch (_) {
      setTimeout(connect, RECONN_MS);
      return;
    }

    const iv = setInterval(() => {
      try { port.postMessage({ t: "ping", ts: Date.now() }); }
      catch (_) { }
    }, PING_MS);

    port.onDisconnect.addListener(() => {
      clearInterval(iv);
      setTimeout(connect, RECONN_MS);
    });
  }

  connect();
})();