# Upgrade Guide

## Upgrading to 1.6.0

Majik Key Client Rust 1.6.0 is aligned with the published `majik-key 1.6.0`
crate and the TypeScript client 1.6.0 lifecycle surface.

The package requires Rust 1.89 or newer. Update the dependency:

```toml
[dependencies]
majik-key-client = "1.6.0"
```

The client crate depends on `majik-key = "1.6.0"` and re-exports the shared
algorithm, contact, and keypair types used by the ecosystem.

## Compatibility

Existing account, active-account, backup, MJKKEY, registry, event, and
Tauri-neutral IPC APIs remain available. Rust keeps its deliberate differences
from TypeScript:

- Operations are synchronous; invoke them from async Tauri commands using
  `spawn_blocking`.
- Account-backed keypair handles borrow the owning account. Drop a handle
  before locking or mutating the account.
- Secret byte buffers use zeroizing storage where the core API provides it.
- Account order is persisted immediately rather than through a browser timer.
- The UI supplies passphrases; the Rust client never prompts.

## Standalone keypair import

`KeyClient::add_account_keypair(id, input, mnemonic, passphrase)` and
`KeyManager::add_keypair` accept standalone inputs supported by
`MajikKeypairInput`. The core validates the complete pair and verifies both
that the mnemonic reproduces the destination account identity and that the
passphrase authorizes modifying its vault. The account's previous lock state
is preserved.

```rust
let pair = source.get_keypair(KeyId::MlDsa65)?;
let mut standalone = pair.to_json()?;
drop(pair);

client.add_account_keypair(
    &account_id,
    &standalone,
    &mnemonic,
    &passphrase,
)?;
standalone.private.zeroize();
```

Standalone pair JSON contains plaintext private material. Prefer zeroizing
types and drop/wipe caller-owned buffers immediately after import.

## MJKC v1 composition

`KeyClient::compose_account_keypair(id, key_ids)` and
`KeyManager::compose_keypair` return a detached, ordered
`MajikCompositeKeypair`. The source account must be unlocked and must hold
each selected key as an eligible stored non-wallet keypair.

```rust
let mut bundle = client.compose_account_keypair(
    &account_id,
    &[KeyId::Ed25519, KeyId::MlDsa87],
)?;

let public = bundle.public()?;
let mut private = bundle.private()?;
private.zeroize();
bundle.destroy();
```

The bundle preserves first-occurrence order, deduplicates repeated identifiers,
and owns zeroizing private buffers. It remains usable after the source account
is locked. Explicitly call `destroy()` when finished.

MJKC is a generic container of independent keypairs, not a signature or KEM
combiner and not an RFC 10073 native composite profile. Use the appropriate
`KeyId::Composite*` profile when a protocol requires a native composite
algorithm.

## IPC security boundary

The transport-agnostic IPC module adds `add_account_keypair` as a one-way
import. A webview may submit a standalone keypair together with the destination
mnemonic and passphrase. IPC does not expose standalone private-key exports or
private MJKC bundle access. Those operations remain trusted Rust APIs.

## Persistence behavior

Create/import operations use create-only repository insertion instead of
upserting an existing account ID. The built-in memory and SQLite repositories
implement this atomically. Custom `KeystoreRepo` implementations should
override `insert()` with atomic create-only semantics when a repository can be
shared by multiple managers.

Manager mutations restore the previous encrypted snapshot when an adapter
writes or removes a record and then reports failure. Application registration
hooks are compensated where possible. No arbitrary external adapter or hook
can provide a distributed transaction guarantee unless its own implementation
supports one.
