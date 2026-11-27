(() => {
  const trustedOrigin = globalThis.ROXY_PASSKEY_TRUSTED_ORIGIN;
  if (location.origin !== trustedOrigin || location.pathname !== "/passkey-unlock-setup") return;
  if (globalThis.__roxyPasskeyNativeFixed === "v3") return;
  globalThis.__roxyPasskeyNativeFixed = "v3";
  const nativeCreate = CredentialsContainer.prototype.create.bind(navigator.credentials);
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
  Object.defineProperty(navigator.credentials, "create", {
    value: create,
    enumerable: true,
    configurable: false,
    writable: false,
  });
})();
