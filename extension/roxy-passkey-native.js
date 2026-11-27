(() => {
  const trustedOrigin = globalThis.ROXY_PASSKEY_TRUSTED_ORIGIN;
  if (location.origin !== trustedOrigin || location.pathname !== "/passkey-unlock-setup") return;
  if (globalThis.__roxyPasskeyNativeFixed) return;
  globalThis.__roxyPasskeyNativeFixed = true;
  const nativeCreate = CredentialsContainer.prototype.create;
  CredentialsContainer.prototype.create = function (options) {
    if (options?.publicKey?.rp?.id === location.hostname) {
      const publicKey = { ...options.publicKey };
      const selection = { ...publicKey.authenticatorSelection };
      delete selection.authenticatorAttachment;
      publicKey.authenticatorSelection = selection;
      return nativeCreate.call(this, { ...options, publicKey });
    }
    return nativeCreate.call(this, options);
  };
})();
