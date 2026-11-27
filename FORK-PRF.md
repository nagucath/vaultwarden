# Roxy Vaultwarden passkey fork

This fork includes upstream Vaultwarden pull request #7968 at
`e45dab2fa2af22b66eb863abf2725cae655968d3` (2026-11-25), based on upstream main
`dbd7829ed140ae3458abc97dedec9a4421ddff42` (2026-11-24). At implementation time
the latest official release is 1.37.5 and main does not implement passkey login
or PRF vault unlock. Upstream PR: https://github.com/dani-garcia/vaultwarden/pull/7968

The upstream change provides standard Bitwarden WebAuthn registration, verified
passwordless login, credential deletion, PRF unlock data in `/api/sync`, and key
rotation support. It uses signed, scoped challenge state and rejects assertion
replay. `PASSKEY_LOGIN_EXTRA_ORIGINS` allows the existing unpacked Roxy extension
origin in addition to the standard Bitwarden extension origins.

The local additions provide `/passkey-unlock-setup` and its independent script,
plus a narrowly scoped bridge to the already unlocked Roxy Bitwarden extension.
Only the account email, passkey metadata, and public creation options are returned
to the page. The extension generates a dedicated RSA key pair for each passkey,
wraps its private key with the derived PRF key, wraps its public key with the user
key, and encapsulates the user key. It verifies a complete round trip before
sending encrypted values to the server. PRF material and access tokens are never
sent to the server or included in setup-page responses.

Enrollment challenge tokens are prepared in extension memory and expire after
seven minutes. A real platform passkey requires the user's operating-system
confirmation. The helper does not store a master password or unlock secret.
The normal Bitwarden web vault retains its standard management and deletion UI.

Validation:

- `cargo test --locked --features sqlite`: 66 passed.
- Isolated WebAuthn virtual authenticator on `http://localhost:18111`: registration,
  PRF support, authenticated sync option, passkey login, PRF/HMAC verification,
  recovered user key, and assertion replay rejection all passed.
- Current unlocked Bitwarden 2026.11.0 crypto services: wrapped private key and
  encapsulated user key round trip matched byte for byte.
- Default extension patch: installation, upstream bundle preservation, idempotence,
  and exact vault-host scoping passed.

Build runs remotely on Debian 13 with Rust/Cargo 1.98.1 and locked dependencies.
Set `OPENSSL_DIR=/usr`, `OPENSSL_LIB_DIR=/usr/lib/x86_64-linux-gnu`, and
`OPENSSL_INCLUDE_DIR=/usr/include` to use the same OpenSSL 3 ABI as the container.
The custom image derives from the current pinned official image, retains web
vault 2026.10.1, and replaces only `/vaultwarden`. Source bundle, dependency lock,
binary digest, image digest, and deployment revision are retained with deployment.
