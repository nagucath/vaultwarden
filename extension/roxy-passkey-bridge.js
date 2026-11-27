(() => {
  const trustedOrigin = globalThis.ROXY_PASSKEY_TRUSTED_ORIGIN;
  if (location.origin !== trustedOrigin || location.pathname !== "/passkey-unlock-setup") return;
  if (globalThis.__roxyPasskeyBridgeInstalled) return;
  globalThis.__roxyPasskeyBridgeInstalled = true;

  window.addEventListener("message", async (event) => {
    if (event.source !== window || event.origin !== trustedOrigin || event.data?.source !== "roxy-passkey-setup") {
      return;
    }

    const { id, action, payload } = event.data;
    try {
      const result = await chrome.runtime.sendMessage({
        type: "roxy-passkey-prf",
        action,
        payload,
      });
      window.postMessage({ source: "roxy-passkey-setup-reply", id, ok: result?.ok === true, result: result?.result, error: result?.error }, trustedOrigin);
    } catch (error) {
      window.postMessage({ source: "roxy-passkey-setup-reply", id, ok: false, error: error?.message || "扩展请求失败。" }, trustedOrigin);
    }
  });
})();
