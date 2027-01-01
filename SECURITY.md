# Security Policy

## Scope

Majik Key Client is an orchestration and persistence layer around the
[Majik Key Rust core](https://github.com/Majikah/majik-key-rs). It manages account
lifecycle, encrypted account persistence, account ordering, and application-facing events.
Cryptographic derivation, key validation, encryption, and MJKKEY framing are implemented by
the core crate.

## Reporting a vulnerability

Please report suspected vulnerabilities through GitHub's private vulnerability reporting
flow for this repository when it is enabled. Do not disclose exploitable details in a public
issue before maintainers have had an opportunity to investigate.

## Handling secrets

- Do not log passphrases, mnemonics, private-key bytes, mnemonic backups, standalone keypair
  imports/exports, or private MJKC bundles.
- The client does not send private key material through its event payloads. Events use public
  account/contact projections or non-secret status values.
- `KeyClient::add_account_keypair` accepts a standalone pair as plaintext inbound material;
  the core validates it against the destination mnemonic and vault passphrase before mutating
  the account. IPC exposes this one-way import only, not a private-key export.
- `KeyClient::compose_account_keypair` returns a detached MJKC bundle to trusted Rust code.
  Its `private()` method returns plaintext key material in zeroizing storage. Call `destroy()`
  promptly and zeroize any detached private buffers obtained from the bundle.
- MJKKEY exports contain encrypted-at-rest account records. Export locks the in-memory account
  and persists that lock state before returning.
- Imported MJKKEY accounts remain locked and require the account passphrase before private
  operations.
- Account-backed keypair handles borrow the owning account. Drop the handle before attempting
  to lock or mutably update that account.
- `MajikKeypairJson` standalone exports contain plaintext private-key bytes, even though the
  private field uses zeroizing storage. Do not persist or transmit them without an appropriate
  encryption and authenticated-transport layer.
- Generic MJKC v1 bundles are ordered containers of independent keypairs, not cryptographic
  combiners and not native RFC 10073 composite profiles.
- Rust's zeroization support reduces the lifetime of secret buffers but cannot guarantee
  forensic erasure of copies held by compilers, registers, upstream cryptographic libraries,
  allocators, swap, or process snapshots.
- Opaque or unsupported registry entries are not treated as usable keys. Passphrase replacement
  refuses entries that this crate cannot safely re-derive instead of silently dropping them.

## Validation

Changes are expected to pass formatting, strict Clippy, all-feature tests,
documentation generation, and the declared Rust 1.89 MSRV job. These checks are implementation
quality gates, not an independent cryptographic audit or certification.
