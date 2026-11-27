(() => {
  const trustedOrigin = globalThis.ROXY_PASSKEY_TRUSTED_ORIGIN;
  if (location.origin !== trustedOrigin || location.pathname !== "/passkey-unlock-setup") return;
  if (globalThis.__roxyPasskeyNativeFixed === "v2") return;
  globalThis.__roxyPasskeyNativeFixed = "v2";
  const nativeCreate = navigator.credentials.create.bind(navigator.credentials);
  const create = function (options) {
    if (options?.publicKey?.rp?.id === location.hostname) {
      const publicKey = { ...options.publicKey };
      const selection = { ...publicKey.authenticatorSelection };
      delete selection.authenticatorAttachment;
      publicKey.authenticatorSelection = selection;
      return nativeCreate({ ...options, publicKey });
    }
    return nativeCreate(options);
  };
  CredentialsContainer.prototype.create = create;
  navigator.credentials.create = create;
})();
