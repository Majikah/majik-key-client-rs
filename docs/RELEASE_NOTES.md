# Release Notes

## 1.6.0

### Added

- Added `KeyManager::add_keypair` and
  `KeyClient::add_account_keypair`, delegating complete pair validation,
  mnemonic provenance, and vault authorization to Majik Key 1.6.0.
- Added `KeyManager::compose_keypair` and
  `KeyClient::compose_account_keypair` for detached, ordered MJKC v1 bundles.
- Re-exported the 1.6.0 standalone-keypair and MJKC types from the client crate.
- Added one-way IPC standalone-keypair import without exposing plaintext key
  exports or private MJKC bundles to webviews.
- Added native RFC 10073 composite profile discovery and lifecycle regressions.

### Changed

- Upgraded the crate version to 1.6.0 and the `majik-key` dependency to 1.6.0.
- Added create-only `KeystoreRepo::insert` and atomic implementations for the
  in-memory and SQLite repositories.
- Added rollback for partial keystore upserts, inserts, removals, registry
  changes, passphrase updates, replacement, and label updates.
- Made new-account persistence and application registration a compensating
  transaction.
- Hardened account replacement and removal when subclass hooks or adapters fail.
- Clarified Rust-specific API differences from TypeScript, preserving borrowed
  handles, synchronous operation, and zeroizing secret buffers.

### Security and compatibility

- Preserved the Rust IPC boundary: private key material is never returned to
  the webview.
- Standalone keypair import is inbound-only; the core checks the original
  mnemonic and destination vault passphrase.
- Generic MJKC v1 bundles remain distinct from native RFC 10073 composite
  algorithms and do not combine cryptographic operations.

### Verification

Formatting, strict Clippy, all-feature tests, documentation generation, and
the Rust 1.89 MSRV job are the release gates. This note does not claim those
checks passed; consult the pull request's Actions results.
