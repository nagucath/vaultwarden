(() => {
  const origin = location.origin;
  const source = "roxy-passkey-setup";
  const replies = new Map();
  let nextId = 0;
  const account = document.getElementById("account");
  const options = document.getElementById("options");
  const registerButton = document.getElementById("register");
  const status = document.getElementById("status");
  const prfSaltPromise = crypto.subtle.digest("SHA-256", new TextEncoder().encode("passwordless-login"));

  function setStatus(message, kind = "") {
    status.textContent = message;
    status.className = kind;
  }
  function request(action, payload = {}) {
    const id = ++nextId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        replies.delete(id);
        reject(new Error("Bitwarden 扩展没有响应；请刷新扩展后重试。"));
      }, 20000);
      replies.set(id, { resolve, reject, timer });
      window.postMessage({ source, id, action, payload }, origin);
    });
  }
  function base64Url(bytes) {
    let binary = "";
    for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  function fromBase64Url(value) {
    const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(binary, (char) => char.charCodeAt(0));
  }
  async function refresh() {
    const result = await request("list");
    account.textContent = result.email || "已连接 Bitwarden";
    registerButton.disabled = !result.ready;
    options.replaceChildren();
    for (const credential of result.credentials || []) {
      const row = document.createElement("li");
      row.textContent = `${credential.name} · ${credential.prfStatus === 0 ? "可解锁保险库" : "仅登录"}`;
      options.append(row);
    }
    if (!result.ready && !(result.credentials || []).some((entry) => entry.prfStatus === 0)) {
      setStatus("等待一次性注册验证…");
    }
  }
  window.addEventListener("message", (event) => {
    if (event.source !== window || event.origin !== origin || event.data?.source !== `${source}-reply`) return;
    const pending = replies.get(event.data.id);
    if (!pending) return;
    clearTimeout(pending.timer);
    replies.delete(event.data.id);
    event.data.ok ? pending.resolve(event.data.result) : pending.reject(new Error(event.data.error || "操作失败。"));
  });
  registerButton.addEventListener("click", async () => {
    registerButton.disabled = true;
    setStatus("等待系统 Passkey 确认…");
    try {
      const prepared = await request("prepare");
      const publicKey = prepared.options;
      publicKey.challenge = fromBase64Url(publicKey.challenge);
      publicKey.user.id = fromBase64Url(publicKey.user.id);
      for (const item of publicKey.excludeCredentials || []) item.id = fromBase64Url(item.id);
      const prfSalt = new Uint8Array(await prfSaltPromise);
      publicKey.extensions = { prf: { eval: { first: prfSalt } } };
      publicKey.authenticatorSelection = {
        ...publicKey.authenticatorSelection,
        residentKey: "required",
        userVerification: "required",
      };
      delete publicKey.authenticatorSelection.authenticatorAttachment;
      const credential = await navigator.credentials.create({ publicKey });
      if (!(credential instanceof PublicKeyCredential)) throw new Error("系统没有返回 Passkey。");
      const prf = credential.getClientExtensionResults().prf;
      let result = prf?.results?.first;
      if (prf?.enabled !== true) throw new Error("此平台验证器未提供 PRF，无法用于快速解锁。");
      if (!result) {
        setStatus("Passkey 已创建，正在验证快速解锁密钥…");
        const assertion = await navigator.credentials.get({ publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          rpId: location.hostname,
          allowCredentials: [{ type: "public-key", id: credential.rawId, transports: credential.response.getTransports?.() || [] }],
          userVerification: "required",
          timeout: 60000,
          extensions: { prf: { eval: { first: prfSalt } } },
        } });
        result = assertion?.getClientExtensionResults().prf?.results?.first;
      }
      if (!result || result.byteLength !== 32) throw new Error("平台没有返回 PRF 解锁密钥。");
      const deviceResponse = {
        id: credential.id,
        rawId: base64Url(credential.rawId),
        type: credential.type,
        response: {
          attestationObject: base64Url(credential.response.attestationObject),
          clientDataJson: base64Url(credential.response.clientDataJSON),
        },
      };
      const saved = await request("register", { deviceResponse, prfOutput: base64Url(result) });
      if (saved.prfStatus !== 0) throw new Error("Passkey 已保存，但保险库解锁尚未启用。");
      setStatus("Passkey 快速解锁已启用。关闭保险库后可选择 Unlock with passkey。", "success");
      await refresh();
    } catch (error) {
      setStatus(error.message || "Passkey 注册失败。", "error");
      registerButton.disabled = false;
    }
  });
  refresh().catch((error) => setStatus(error.message, "error"));
})();
