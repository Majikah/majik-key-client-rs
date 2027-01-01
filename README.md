# Majik Key Client (Rust)

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

[![Crates.io](https://img.shields.io/crates/v/majik-key-client.svg?logo=rust&color=D34516)](https://crates.io/crates/majik-key-client) ![crates downloads](https://img.shields.io/crates/d/majik-key-client?logo=rust&color=D34516&label=Downloads) [![Socket Badge](https://badge.socket.dev/cargo/package/majik-key-client)](https://badge.socket.dev/cargo/package/majik-key-client) [![Documentation](https://docs.rs/majik-key-client/badge.svg)](https://docs.rs/majik-key-client) [![License](https://img.shields.io/badge/License-Apache_2.0-D34516.svg)](https://opensource.org/licenses/Apache-2.0) ![Rust](https://img.shields.io/badge/Rust-Ready-D34516) 

**Majik Key Client** is the foundational root class that powers all Majikah application clients. It acts as the central orchestration layer for `@majikah/majik-key`, handling everything from multi-account lifecycle management to client state persistence, so downstream apps (like Majik Signature or Majik Buwiz) get unified, battle-tested cryptographic management out of the box.

Rust port of the TS [`MajikKeyClient`](https://www.npmjs.com/package/@majikah/majik-key-client) (+ `MajikKeyManager`, `MajikKeyClientStateManager`, keystore and
client-state adapters), built on the published [`majik-key`](https://crates.io/crates/majik-key) crate.

---

## Why Majik Key Client?
[![Zenodo](https://img.shields.io/badge/Technical%20Whitepaper-Zenodo-1682D4?style=for-the-badge&logo=zenodo&logoColor=white)](https://doi.org/10.5281/zenodo.23208491) [![Majikah](https://img.shields.io/badge/Read%20the%20Article-Majikah-EA7F05?style=for-the-badge)](https://majikah.solutions/articles/majik-key-whitepaper)



```
src/
  error.rs          KeyClientError (+ IPC-friendly Serialize)
  events.rs         ClientEvent + EventBus (names match the TS events)
  schema.rs         majik_keys / majik_client_state DDL (same tables as the TS adapters)
  storage.rs        KeystoreRepo / ClientStateRepo traits
  sqlite.rs         rusqlite repos over Arc<Mutex<Connection>>  (your SQLCipher connection)
  memory.rs         in-memory repos (tests)
  key_manager.rs    KeyManager  - owns the unlocked-key cache
  state_manager.rs  ClientStateManager (+ account order)
  client.rs         KeyClient<H: AccountHooks> - the orchestrator (accounts are majik-contact MajikContacts)
tests/client.rs     behavioural tests (majik-key 1.6.0, Contact V2, real Argon2id/ML-KEM/ML-DSA)
```

Requires `majik-key` 1.6.0 (re-exports `majik-contact` 1.0.0) and Rust 1.89 or newer.

## Crypto-agile account operations

The client keeps the original convenience methods and also exposes the complete
`MajikKeyCreateOptions` model for optional algorithm selection:

```rust
use majik_key_client::{KeyClient, KeyId, MajikKeyCreateOptions, MnemonicLanguage, NoHooks};

let mut client = KeyClient::in_memory(NoHooks);
let options = MajikKeyCreateOptions {
    mnemonic_language: Some(MnemonicLanguage::En),
    keys: vec![KeyId::MlKem1024, KeyId::MlDsa65],
    ..Default::default()
};
let account = client.create_account_with_options(
    &mnemonic, &passphrase, Some("Extended"), None, &options,
)?;

let inventory = client.list_account_keys(&account.id)?;
let pair = client.get_account_keypair(&account.id, KeyId::MlDsa65)?;
let public_key = pair.public()?;
// Drop the borrowed handle before mutating or locking the account.
drop(pair);

let added = client.add_account_keys(
    &account.id, &[KeyId::Eth], &mnemonic, &passphrase,
)?;
# let _ = (inventory, public_key, added);
```

Registry reads are safe metadata/public-key operations. Account-backed keypair handles borrow
the account, so Rust prevents a concurrent lock or mutation while a handle is alive. Private
key access returns an owned zeroizing buffer.

### Standalone keypair import and MJKC v1 composition

The Rust client exposes the standalone-keypair and generic-composition operations
introduced by the TypeScript 1.6.0 client. Both delegate cryptographic validation
and account-state rules to `majik-key 1.6.0`.

A standalone pair is accepted only when the core validates its complete
public/private material, proves that it was derived from the destination
account's original mnemonic, and verifies the current vault passphrase. The
account's existing locked/unlocked state is preserved.

```rust
use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions};
use zeroize::Zeroize;

let source = MajikKey::create(
    &mnemonic,
    &passphrase,
    Some("Source"),
    &MajikKeyCreateOptions {
        keys: vec![KeyId::MlDsa65],
        ..Default::default()
    },
)?;
let pair = source.get_keypair(KeyId::MlDsa65)?;
let mut standalone = pair.to_json()?;
drop(pair);

let added = client.add_account_keypair(
    &account_id,
    &standalone,
    &mnemonic,
    &passphrase,
)?;
standalone.private.zeroize();
# let _ = added;
```

To compose independently stored keypairs, use the detached MJKC v1 bundle:

```rust
let mut bundle = client.compose_account_keypair(
    &account_id,
    &[KeyId::Ed25519, KeyId::MlDsa87, KeyId::Ed25519],
)?;

assert_eq!(bundle.algorithms(), &[KeyId::Ed25519, KeyId::MlDsa87]);
let public_bundle = bundle.public()?;
let mut private_bundle = bundle.private()?;
private_bundle.zeroize();
bundle.destroy();
# let _ = public_bundle;
```

MJKC preserves first-occurrence ordering and deduplicates repeated IDs. It is a
container of independent keypairs, not a signature/KEM combiner and not an RFC
10073 native composite algorithm. Native profiles remain distinct registry IDs
such as `KeyId::CompositeMlDsa65Ed25519`. The returned MJKC bundle is detached
from the account and remains usable after the account is locked; destroy it
promptly when finished.

Encrypted account files can be exchanged as native MJKKEY containers:

```rust
let bytes = client.export_account_mjkkey(&account.id)?; // Locks and persists the account.
let restored = client.import_account_mjkkey(&bytes, None)?; // Imported account remains locked.
# let _ = restored;
```

Mnemonic-backup passphrase replacement retains the account's implemented registry algorithms.
Opaque or unsupported entries that this crate cannot safely re-derive are rejected rather than
silently discarded.

## Tauri and WebView IPC

The transport-agnostic `ipc` module mirrors the account and registry operations without
introducing a Tauri dependency. Account snapshots and lifecycle events emit validated Contact V2
payloads (`schemaVersion: 2` with canonical algorithm-indexed `keys`). Import accepts both legacy
unversioned V1 and V2 serialized contacts; accepted V1 contacts are normalized to V2 on output. Account creation and mnemonic restore accept optional `keys`
arrays of namespaced `KeyId` strings. Existing callers that omit `keys` retain the default
core key set.

The safe IPC registry surface includes `supported_key_ids`, `list_account_keys`,
`has_account_key`, `has_account_keys`, `add_account_keys`, and the one-way
`add_account_keypair` import operation. Registry inventory returns algorithm metadata and
public keys only. The IPC module may accept a standalone keypair as inbound import after the
caller supplies the original mnemonic and current passphrase, but it does not expose
`MajikKeypair::private()`, standalone private-key exports, or private MJKC bundles to the
webview. Plaintext private-key access remains in trusted Rust code.

`export_account_mjkkey` returns the complete encrypted MJKKEY container and locks the account
before returning. `import_account_mjkkey` validates and stores the container as a locked
account. The UI may save or transfer those encrypted bytes, but it must never treat the
container as plaintext key material.

Verify:

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
```

---

## License

**License:** [Apache-2.0](LICENSE) — free for personal and commercial use.

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)


**Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)

**GitHub**: [https://github.com/Majikah](https://github.com/Majikah)

**Project Repository**: [https://github.com/Majikah/majik-key-client-rs](https://github.com/Majikah/majik-key-client-rs)

**Technical Whitepaper**: [https://zenodo.org/records/23208491](https://zenodo.org/records/23208491)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)