(() => {
  if (globalThis.__roxyPasskeySetupInstalled === "v3") return;
  if (globalThis.__roxyPasskeySetupListener) chrome.runtime.onMessage.removeListener(globalThis.__roxyPasskeySetupListener);
  globalThis.__roxyPasskeySetupInstalled = "v3";
  const trustedOrigin = globalThis.ROXY_PASSKEY_TRUSTED_ORIGIN;
  if (!trustedOrigin) throw new Error("Passkey server origin is not configured.");

  function readOnce(observable) {
    return new Promise((resolve, reject) => {
      let subscription;
      let settled = false;
      subscription = observable.subscribe({
        next(value) {
          if (settled) return;
          settled = true;
          resolve(value);
          subscription?.unsubscribe();
        },
        error(error) {
          if (settled) return;
          settled = true;
          reject(error);
        },
      });
      if (settled) subscription.unsubscribe();
    });
  }

  function decodeBase64Url(value) {
    const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "="));
    return Uint8Array.from(binary, (char) => char.charCodeAt(0));
  }

  async function getApp() {
    for (let attempt = 0; attempt < 50; attempt++) {
      const app = globalThis.bitwardenMain?.ossMain;
      if (app?.apiService && app?.keyService) return app;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw new Error("Bitwarden 正在启动，请刷新页面后重试。");
  }

  async function run(message, sender) {
    const senderUrl = new URL(sender.url || "");
    if (senderUrl.origin !== trustedOrigin || senderUrl.pathname !== "/passkey-unlock-setup" || sender.frameId !== 0) {
      throw new Error("此操作只允许从 Vaultwarden Passkey 设置页发起。");
    }
    const app = await getApp();
    const account = await readOnce(app.accountService.activeAccount$);
    if (!account?.id) throw new Error("Bitwarden 当前没有登录账号。");
    const userId = account.id;
    const environment = await readOnce(app.environmentService.getEnvironment$(userId));
    if (new URL(environment.getWebVaultUrl()).origin !== trustedOrigin) {
      throw new Error("当前 Bitwarden 账号不属于此服务器。");
    }
    let prepared = globalThis.__roxyPasskeyEnrollment;
    if (message.action === "register") {
      const clientData = message.payload?.deviceResponse?.response?.clientDataJson;
      if (typeof clientData !== "string" || clientData.length > 16384) throw new Error("注册响应无效。");
      const challenge = JSON.parse(new TextDecoder().decode(decodeBase64Url(clientData))).challenge;
      prepared = [prepared, ...(globalThis.__roxyPasskeyPreviousEnrollments || [])]
        .find((item) => item?.userId === userId && item.expiresAt > Date.now() && item.options?.challenge === challenge);
    }
    const ready = prepared?.userId === userId && prepared.expiresAt > Date.now();

    if (message.action === "list") {
      const response = await app.apiService.send("GET", "/webauthn", null, userId, true);
      return { email: account.email, ready, credentials: (response?.data || []).map(({ id, name, prfStatus }) => ({ id, name, prfStatus })) };
    }
    if (!ready) throw new Error("一次性注册验证尚未准备好或已过期。");
    if (message.action === "prepare") return { options: prepared.options };
    if (message.action !== "register") throw new Error("未知 Passkey 操作。");
    const { deviceResponse, prfOutput } = message.payload || {};
    if (typeof deviceResponse?.id !== "string" || !/^[A-Za-z0-9_-]{1,4096}$/.test(deviceResponse.id)) {
      throw new Error("Passkey 标识无效。");
    }
    if (typeof prfOutput !== "string") throw new Error("平台没有返回 PRF 密钥。");
    const prf = decodeBase64Url(prfOutput);
    if (prf.length !== 32) throw new Error("平台返回的 PRF 密钥长度无效。");
    const userKey = await readOnce(app.keyService.userKey$(userId));
    if (!userKey) throw new Error("请先解锁 Bitwarden vault，再添加 Passkey。");

    const encKey = await app.cryptoFunctionService.hkdfExpand(prf, "enc", 32, "sha256");
    const macKey = await app.cryptoFunctionService.hkdfExpand(prf, "mac", 32, "sha256");
    const prfKeyBytes = new Uint8Array(64);
    prfKeyBytes.set(new Uint8Array(encKey));
    prfKeyBytes.set(new Uint8Array(macKey), 32);
    const prfKey = new userKey.constructor(prfKeyBytes);
    const [publicKey, privateKey] = await app.cryptoFunctionService.rsaGenerateKeyPair(2048);
    const encryptedPrivateKey = await app.encryptService.wrapDecapsulationKey(privateKey, prfKey);
    const encryptedPublicKey = await app.encryptService.wrapEncapsulationKey(publicKey, userKey);
    const encryptedUserKey = await app.encryptService.encapsulateKeyUnsigned(userKey, publicKey);
    const recoveredPrivate = await app.encryptService.unwrapDecapsulationKey(encryptedPrivateKey, prfKey);
    const recoveredUserKey = await app.encryptService.decapsulateKeyUnsigned(encryptedUserKey, recoveredPrivate);
    if (JSON.stringify(userKey.toEncoded()) !== JSON.stringify(recoveredUserKey.toEncoded())) {
      throw new Error("Passkey 加密往返验证失败，注册未提交。");
    }
    prf.fill(0);
    prfKeyBytes.fill(0);

    const credential = await app.apiService.send("POST", "/webauthn", {
      deviceResponse,
      name: "Roxy · Passkey",
      token: prepared.token,
      supportsPrf: true,
      encryptedPrivateKey: encryptedPrivateKey.toJSON(),
      encryptedPublicKey: encryptedPublicKey.toJSON(),
      encryptedUserKey: encryptedUserKey.toJSON(),
    }, userId, true);
    globalThis.__roxyPasskeyEnrollment = null;
    globalThis.__roxyPasskeyPreviousEnrollments = [];
    let synced = false;
    try {
      synced = await Promise.race([
        app.syncService.fullSync(true),
        new Promise((resolve) => setTimeout(() => resolve(false), 5000)),
      ]);
    } catch (_) {
      // The verified credential is already saved. A subsequent normal sync can load it.
    }
    return { registered: true, prfStatus: credential.prfStatus, synced: !!synced };
  }

  const listener = (message, sender, sendResponse) => {
    if (message?.type !== "roxy-passkey-prf") return false;
    run(message, sender)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((error) => sendResponse({ ok: false, error: error?.message || "Passkey 操作失败。" }));
    return true;
  };
  globalThis.__roxyPasskeySetupListener = listener;
  chrome.runtime.onMessage.addListener(listener);
})();
