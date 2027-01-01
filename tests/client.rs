//! Behavioural tests for the key client. Argon2id runs on every create/unlock, so Cargo.toml
//! optimises dependencies even in dev builds; run with `cargo test` as usual.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions, MajikKeyJson, MnemonicLanguage};
use majik_key_client::{
    init_schema, AccountHooks, ClientEvent, KeyClient, KeyClientError, KeystoreRepo,
    MajikContact, MajikContactMeta, MemoryClientStateRepo, MemoryKeystoreRepo, NoHooks,
    SharedConnection,
};
use rusqlite::Connection;
use zeroize::Zeroize;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASS: &str = "correct horse battery staple";
const PASS2: &str = "a completely different passphrase";

fn memory_client() -> KeyClient {
    KeyClient::in_memory(NoHooks)
}

fn shared_conn() -> SharedConnection {
    Arc::new(Mutex::new(Connection::open_in_memory().unwrap()))
}

fn sqlite_client(conn: &SharedConnection) -> KeyClient {
    KeyClient::with_sqlite(NoHooks, Arc::clone(conn)).unwrap()
}

/// A deterministic adapter fault injector: it commits a save/remove, then returns an error.
struct FailAfterMutationRepo {
    inner: Arc<MemoryKeystoreRepo>,
    fail_after_save: Arc<AtomicBool>,
    fail_after_remove: Arc<AtomicBool>,
}

impl FailAfterMutationRepo {
    fn new() -> (
        Self,
        Arc<MemoryKeystoreRepo>,
        Arc<AtomicBool>,
        Arc<AtomicBool>,
    ) {
        let inner = Arc::new(MemoryKeystoreRepo::new());
        let fail_after_save = Arc::new(AtomicBool::new(false));
        let fail_after_remove = Arc::new(AtomicBool::new(false));
        (
            Self {
                inner: Arc::clone(&inner),
                fail_after_save: Arc::clone(&fail_after_save),
                fail_after_remove: Arc::clone(&fail_after_remove),
            },
            inner,
            fail_after_save,
            fail_after_remove,
        )
    }
}

impl KeystoreRepo for FailAfterMutationRepo {
    fn save(&self, key: &MajikKeyJson) -> majik_key_client::Result<()> {
        self.inner.save(key)?;
        if self.fail_after_save.swap(false, Ordering::SeqCst) {
            return Err(KeyClientError::Storage(
                "injected save failure after commit".into(),
            ));
        }
        Ok(())
    }

    fn get_by_id(&self, id: &str) -> majik_key_client::Result<Option<MajikKeyJson>> {
        self.inner.get_by_id(id)
    }

    fn list(&self) -> majik_key_client::Result<Vec<MajikKeyJson>> {
        self.inner.list()
    }

    fn remove(&self, id: &str) -> majik_key_client::Result<bool> {
        let removed = self.inner.remove(id)?;
        if self.fail_after_remove.swap(false, Ordering::SeqCst) {
            return Err(KeyClientError::Storage(
                "injected remove failure after commit".into(),
            ));
        }
        Ok(removed)
    }

    fn clear(&self) -> majik_key_client::Result<()> {
        self.inner.clear()
    }

    fn count(&self) -> majik_key_client::Result<usize> {
        self.inner.count()
    }

    fn exists(&self, id: &str) -> majik_key_client::Result<bool> {
        self.inner.exists(id)
    }

    fn bulk_save(&self, keys: &[MajikKeyJson]) -> majik_key_client::Result<()> {
        self.inner.bulk_save(keys)
    }

    fn bulk_remove(&self, ids: &[String]) -> majik_key_client::Result<()> {
        self.inner.bulk_remove(ids)
    }

    fn insert(&self, key: &MajikKeyJson) -> majik_key_client::Result<()> {
        self.inner.insert(key)
    }
}

fn fault_injected_client() -> (
    KeyClient,
    Arc<MemoryKeystoreRepo>,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
) {
    let (repo, inner, fail_after_save, fail_after_remove) = FailAfterMutationRepo::new();
    let client = KeyClient::new(
        NoHooks,
        Box::new(repo),
        Box::new(MemoryClientStateRepo::new()),
    );
    (client, inner, fail_after_save, fail_after_remove)
}

fn stored_json(conn: &SharedConnection, id: &str) -> String {
    conn.lock()
        .unwrap()
        .query_row("SELECT json FROM majik_keys WHERE id = ?1", [id], |r| {
            r.get::<_, String>(0)
        })
        .unwrap()
}

#[test]
fn create_account_registers_and_activates() {
    let mut c = memory_client();
    let created = c
        .create_account(MNEMONIC, PASS, Some("Main"), None, MnemonicLanguage::En)
        .unwrap();

    assert_eq!(created.id, created.fingerprint);
    assert!(!created.backup.is_empty());

    let active = c.get_active_account().unwrap();
    assert_eq!(active.id(), created.id);
    assert_eq!(active.meta.label.as_deref(), Some("Main"));
    assert_eq!(active.fingerprint(), created.fingerprint);
    assert!(c.is_account_active(&created.id));
    assert!(c.get_active_account_key().unwrap().is_unlocked());
    assert!(c.has_signing_capability(None));
    assert_eq!(c.list_own_accounts().len(), 1);
}

#[test]
fn create_same_mnemonic_twice_is_rejected_without_touching_the_stored_key() {
    let conn = shared_conn();
    let mut c = sqlite_client(&conn);
    let created = c
        .create_account(MNEMONIC, PASS, None, None, MnemonicLanguage::En)
        .unwrap();
    let before = stored_json(&conn, &created.id);

    let err = c
        .create_account(MNEMONIC, PASS2, None, None, MnemonicLanguage::En)
        .unwrap_err();
    assert!(matches!(err, KeyClientError::DuplicateAccount));
    assert_eq!(stored_json(&conn, &created.id), before);
}

#[test]
fn sqlite_roundtrip_hydrate_unlock_and_wrong_passphrase() {
    let conn = shared_conn();
    let id = {
        let mut c = sqlite_client(&conn);
        c.create_account(MNEMONIC, PASS, Some("Main"), None, MnemonicLanguage::En)
            .unwrap()
            .id
    };

    let mut c2 = sqlite_client(&conn);
    let report = c2.hydrate().unwrap();
    assert_eq!(report.keys_loaded, 1);
    assert!(report.keys_skipped.is_empty());
    assert!(report.accounts_failed.is_empty());

    assert_eq!(c2.get_active_account().unwrap().id(), id);
    assert!(!c2.get_active_account_key().unwrap().is_unlocked());

    assert!(!c2.is_passphrase_valid("wrong passphrase", None).unwrap());
    assert!(c2.is_passphrase_valid(PASS, None).unwrap());

    assert!(c2.unlock_account(&id, "wrong passphrase").is_err());
    assert!(!c2.get_active_account_key().unwrap().is_unlocked());

    c2.unlock_account(&id, PASS).unwrap();
    assert!(c2.get_active_account_key().unwrap().is_unlocked());
    // Unlocking an already-unlocked account is a no-op, not an error (TS parity).
    c2.unlock_account(&id, PASS).unwrap();
}

#[test]
fn ensure_identity_unlocked_never_prompts() {
    let conn = shared_conn();
    let id = {
        let mut c = sqlite_client(&conn);
        c.create_account(MNEMONIC, PASS, None, None, MnemonicLanguage::En)
            .unwrap()
            .id
    };
    let mut c2 = sqlite_client(&conn);
    c2.hydrate().unwrap();

    let err = c2.ensure_identity_unlocked(&id).unwrap_err();
    assert!(matches!(err, KeyClientError::UnlockRequired(_)));
    assert_eq!(err.kind(), "unlockRequired");

    // A locked account cannot be made active unless the caller bypasses the identity check.
    assert!(!c2.set_active_account(&id, false).unwrap());
}

#[test]
fn active_account_and_order_persist_across_restarts() {
    let conn = shared_conn();
    let (a, b) = {
        let mut c = sqlite_client(&conn);
        let a = c
            .create_account(MNEMONIC, PASS, Some("A"), None, MnemonicLanguage::En)
            .unwrap()
            .id;
        let second = c.generate_mnemonic(128, MnemonicLanguage::En).unwrap();
        let b = c
            .create_account(&second, PASS, Some("B"), None, MnemonicLanguage::En)
            .unwrap()
            .id;

        // First account created stays active; the second is appended.
        assert_eq!(c.get_active_account().unwrap().id(), a);
        assert_eq!(c.list_own_accounts()[1].id(), b);

        assert!(c.set_active_account(&b, true).unwrap());
        assert_eq!(c.get_active_account().unwrap().id(), b);
        (a, b)
    };

    let mut c2 = sqlite_client(&conn);
    c2.hydrate().unwrap();
    let order: Vec<String> = c2
        .list_own_accounts()
        .iter()
        .map(|x| x.id().to_string())
        .collect();
    assert_eq!(order, vec![b, a]);
}

#[test]
fn events_fire_in_ts_order() {
    let mut c = memory_client();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&seen);
    let sub = c.subscribe(Arc::new(move |e: &ClientEvent| {
        sink.lock().unwrap().push(e.name().to_string());
    }));

    let id = c
        .create_account(MNEMONIC, PASS, None, None, MnemonicLanguage::En)
        .unwrap()
        .id;
    c.lock_account(&id);
    c.unlock_account(&id, PASS).unwrap();
    c.update_account_label(&id, "Renamed").unwrap();
    assert!(c.remove_own_account(&id).unwrap());

    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            "active-account-change",
            "new-account",
            "lock",
            "unlock",
            "updated-account",
            "removed-account",
            "active-account-change",
        ]
    );

    assert!(c.unsubscribe(sub));
    assert!(!c.unsubscribe(sub));

    // Wire format spot-check.
    let ev = ClientEvent::RemovedAccount("x".into());
    assert_eq!(
        serde_json::to_string(&ev).unwrap(),
        r#"{"type":"removed-account","payload":"x"}"#
    );
}

#[test]
fn duplicate_backup_import_is_rejected_before_anything_is_written() {
    let conn = shared_conn();
    let mut c = sqlite_client(&conn);
    let id = c
        .create_account(MNEMONIC, PASS, None, None, MnemonicLanguage::En)
        .unwrap()
        .id;
    let backup = c.export_account_mnemonic_backup(&id, MNEMONIC).unwrap();
    let before = stored_json(&conn, &id);

    let err = c
        .import_account_from_mnemonic_backup(
            &backup,
            MNEMONIC,
            PASS2,
            None,
            None,
            MnemonicLanguage::En,
        )
        .unwrap_err();
    assert!(matches!(err, KeyClientError::DuplicateAccount));
    assert_eq!(stored_json(&conn, &id), before);
}

#[test]
fn import_into_a_fresh_client_then_replace_passphrase() {
    // Source device.
    let src = shared_conn();
    let mut a = sqlite_client(&src);
    let id = a
        .create_account(MNEMONIC, PASS, Some("Main"), None, MnemonicLanguage::En)
        .unwrap()
        .id;
    let backup = a.export_account_mnemonic_backup(&id, MNEMONIC).unwrap();

    // Fresh device: import from backup.
    let dst = shared_conn();
    let mut b = sqlite_client(&dst);
    let imported = b
        .import_account_from_mnemonic_backup(
            &backup,
            MNEMONIC,
            PASS,
            Some("Imported"),
            None,
            MnemonicLanguage::En,
        )
        .unwrap();
    assert_eq!(imported.id, id);

    // Forgot the passphrase: recover with backup + mnemonic.
    b.lock_account(&id);
    b.replace_passphrase(&backup, MNEMONIC, PASS2, &id, None)
        .unwrap();
    b.lock_account(&id);
    assert!(b.verify_passphrase(&id, PASS2).unwrap());
    assert!(!b.verify_passphrase(&id, PASS).unwrap());
}

#[test]
fn replace_account_refreshes_label_and_keeps_active() {
    let mut c = memory_client();
    let id = c
        .create_account(MNEMONIC, PASS, Some("Old"), None, MnemonicLanguage::En)
        .unwrap()
        .id;
    let backup = c.export_account_mnemonic_backup(&id, MNEMONIC).unwrap();

    let replaced = c
        .replace_account_from_mnemonic_backup(
            &backup,
            MNEMONIC,
            PASS2,
            Some("New"),
            None,
            MnemonicLanguage::En,
        )
        .unwrap();
    assert_eq!(replaced.id, id);
    assert_eq!(c.list_own_accounts().len(), 1);
    assert_eq!(
        c.get_active_account().unwrap().meta.label.as_deref(),
        Some("New")
    );

    c.lock_account(&id);
    assert!(c.verify_passphrase(&id, PASS2).unwrap());
    assert!(!c.verify_passphrase(&id, PASS).unwrap());
}

#[test]
fn update_passphrase_and_label() {
    let mut c = memory_client();
    let id = c
        .create_account(MNEMONIC, PASS, Some("Main"), None, MnemonicLanguage::En)
        .unwrap()
        .id;

    c.update_passphrase(&id, PASS, PASS2).unwrap();
    c.lock_account(&id);
    assert!(c.verify_passphrase(&id, PASS2).unwrap());
    assert!(!c.verify_passphrase(&id, PASS).unwrap());

    c.update_account_label(&id, "Renamed").unwrap();
    assert_eq!(
        c.get_own_account_by_id(&id).unwrap().meta.label.as_deref(),
        Some("Renamed")
    );
    assert_eq!(c.key_manager().get(&id).unwrap().label(), "Renamed");
}

#[test]
fn remove_active_account_promotes_the_next_one() {
    let mut c = memory_client();
    let a = c
        .create_account(MNEMONIC, PASS, None, None, MnemonicLanguage::En)
        .unwrap()
        .id;
    let second = c.generate_mnemonic(128, MnemonicLanguage::En).unwrap();
    let b = c
        .create_account(&second, PASS, None, None, MnemonicLanguage::En)
        .unwrap()
        .id;

    assert!(c.remove_own_account(&a).unwrap());
    assert!(!c.remove_own_account(&a).unwrap());
    assert_eq!(c.get_active_account().unwrap().id(), b);
    assert!(c.key_manager().get(&a).is_none());
}

#[test]
fn reset_data_clears_memory_and_database() {
    let conn = shared_conn();
    let mut c = sqlite_client(&conn);
    c.create_account(MNEMONIC, PASS, None, None, MnemonicLanguage::En)
        .unwrap();

    c.reset_data().unwrap();
    assert!(c.get_active_account().is_none());
    assert!(c.list_own_accounts().is_empty());

    let keys: i64 = conn
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM majik_keys", [], |r| r.get(0))
        .unwrap();
    let state: i64 = conn
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM majik_client_state", [], |r| r.get(0))
        .unwrap();
    assert_eq!((keys, state), (0, 0));
}

#[test]
fn schema_init_is_idempotent_and_matches_ts_tables() {
    let conn = shared_conn();
    init_schema(&conn).unwrap();
    init_schema(&conn).unwrap();

    let mut names: Vec<String> = {
        let guard = conn.lock().unwrap();
        let mut stmt = guard
            .prepare("SELECT name FROM sqlite_master WHERE name LIKE 'majik_%' OR name LIKE 'idx_majik_%' ORDER BY name")
            .unwrap();
        let rows = stmt.query_map([], |r| r.get::<_, String>(0)).unwrap();
        rows.map(|r| r.unwrap()).collect()
    };
    names.sort();
    assert!(names.contains(&"majik_keys".to_string()));
    assert!(names.contains(&"majik_client_state".to_string()));
    assert!(names.contains(&"idx_majik_keys_timestamp".to_string()));
    assert!(names.contains(&"idx_majik_keys_public_key".to_string()));
}

#[test]
fn error_serialises_for_ipc() {
    let e = KeyClientError::UnlockRequired("abc".into());
    assert_eq!(
        serde_json::to_string(&e).unwrap(),
        r#"{"kind":"unlockRequired","message":"Account \"abc\" must be unlocked first"}"#
    );
}

#[test]
fn own_account_is_a_full_majik_contact() {
    let mut c = memory_client();
    let meta = MajikContactMeta {
        notes: Some("hi".into()),
        ..Default::default()
    };
    let created = c
        .create_account(
            MNEMONIC,
            PASS,
            Some("Main"),
            Some(meta),
            MnemonicLanguage::En,
        )
        .unwrap();

    let acct = c.get_own_account_by_id(&created.id).unwrap();
    assert_eq!(acct.fingerprint(), created.fingerprint);
    assert!(!acct.ml_key().is_empty());
    assert!(!acct.ed_public_key_base64().is_empty());
    assert!(!acct.ml_dsa_public_key_base64().is_empty());
    // Label defaults to the key's label; caller-supplied meta fields are kept.
    assert_eq!(acct.meta.label.as_deref(), Some("Main"));
    assert_eq!(acct.meta.notes.as_deref(), Some("hi"));

    // Persistent JSON form round-trips losslessly.
    let serialized = acct.to_json().unwrap();
    let round = MajikContact::from_json(serde_json::to_value(&serialized).unwrap()).unwrap();
    assert_eq!(&round, acct);

    // Event payloads use the serialized contact.
    let ev = ClientEvent::NewAccount(serialized);
    let v = serde_json::to_value(&ev).unwrap();
    assert_eq!(v["type"], "new-account");
    assert_eq!(v["payload"]["schemaVersion"], 2);
    assert!(v["payload"]["keys"].is_array());
    assert!(v["payload"]["publicKeyBase64"].is_string());
    assert_eq!(v["payload"]["id"], created.id.as_str());
    assert_eq!(c.list_own_accounts_json().unwrap().len(), 1);
    assert_eq!(c.active_account_json().unwrap().unwrap().id, created.id);
}

struct Recorder {
    log: Arc<Mutex<Vec<String>>>,
    fail_register: bool,
}

impl AccountHooks for Recorder {
    fn on_account_registered(&mut self, a: &MajikContact) -> majik_key_client::Result<()> {
        self.log.lock().unwrap().push(format!("reg:{}", a.id()));
        if self.fail_register {
            return Err(KeyClientError::Invalid("boom".into()));
        }
        Ok(())
    }
    fn on_account_removed(&mut self, id: &str) -> majik_key_client::Result<()> {
        self.log.lock().unwrap().push(format!("rm:{id}"));
        Ok(())
    }
    fn on_reset_key_data(&mut self) -> majik_key_client::Result<()> {
        self.log.lock().unwrap().push("reset".into());
        Ok(())
    }
}

#[test]
fn hooks_run_in_order() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut c = KeyClient::in_memory(Recorder {
        log: Arc::clone(&log),
        fail_register: false,
    });
    let id = c
        .create_account(MNEMONIC, PASS, None, None, MnemonicLanguage::En)
        .unwrap()
        .id;
    assert!(c.remove_own_account(&id).unwrap());
    c.reset_data().unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        vec![format!("reg:{id}"), format!("rm:{id}"), "reset".to_string()]
    );
}

#[test]
fn failing_registration_hook_rolls_back_the_in_memory_account() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut c = KeyClient::in_memory(Recorder {
        log,
        fail_register: true,
    });
    let err = c
        .create_account(MNEMONIC, PASS, None, None, MnemonicLanguage::En)
        .unwrap_err();
    assert!(matches!(err, KeyClientError::Invalid(_)));
    assert!(c.list_own_accounts().is_empty());
    assert!(c.get_active_account().is_none());
}

#[test]
fn rust_client_exposes_majik_key_160_native_composite_profiles() {
    let supported = KeyClient::<NoHooks>::supported_key_ids();
    assert!(supported.contains(&KeyId::CompositeMlDsa44Ed25519));
    assert!(supported.contains(&KeyId::CompositeMlDsa65Ed25519));
    assert!(supported.contains(&KeyId::CompositeMlDsa65EcdsaP256));
}

#[test]
fn standalone_keypair_import_preserves_lock_state_and_validates_provenance() {
    let options = MajikKeyCreateOptions {
        mnemonic_language: Some(MnemonicLanguage::En),
        keys: vec![KeyId::MlDsa65],
        ..Default::default()
    };
    let source = MajikKey::create(MNEMONIC, PASS, Some("Source"), &options).unwrap();
    let source_pair = source.get_keypair(KeyId::MlDsa65).unwrap();
    let mut exported = source_pair.to_json().unwrap();
    drop(source_pair);

    let mut client = memory_client();
    let created = client
        .create_account(
            MNEMONIC,
            PASS,
            Some("Destination"),
            None,
            MnemonicLanguage::En,
        )
        .unwrap();
    client.lock_account(&created.id);

    // A wrong mnemonic or passphrase cannot add a valid but foreign/un-authorized pair.
    assert!(client
        .add_account_keypair(
            &created.id,
            &exported,
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            PASS,
        )
        .is_err());
    assert!(client
        .add_account_keypair(&created.id, &exported, MNEMONIC, PASS2)
        .is_err());
    assert!(!client.has_account_key(&created.id, KeyId::MlDsa65).unwrap());

    let added = client
        .add_account_keypair(&created.id, &exported, MNEMONIC, PASS)
        .unwrap();
    assert_eq!(added, KeyId::MlDsa65);
    assert!(client.has_account_key(&created.id, KeyId::MlDsa65).unwrap());
    assert!(!client.is_account_unlocked(&created.id));

    // The exported standalone JSON contains plaintext key material.
    exported.private.zeroize();
}

#[test]
fn client_composes_ordered_deduplicated_mjkc_and_disposes_private_material() {
    let mut client = memory_client();
    let created = client
        .create_account(
            MNEMONIC,
            PASS,
            Some("Composition"),
            None,
            MnemonicLanguage::En,
        )
        .unwrap();

    let mut bundle = client
        .compose_account_keypair(
            &created.id,
            &[KeyId::MlDsa87, KeyId::Ed25519, KeyId::MlDsa87],
        )
        .unwrap();

    assert_eq!(bundle.algorithms(), &[KeyId::MlDsa87, KeyId::Ed25519]);
    assert_eq!(bundle.purpose().as_str(), "signature");
    assert!(!bundle.public().unwrap().is_empty());

    let mut private = bundle.private().unwrap();
    assert!(!private.is_empty());
    private.zeroize();
    bundle.destroy();
    assert!(bundle.is_destroyed());
    assert!(bundle.private().is_err());
}

#[test]
fn sqlite_registration_failure_rolls_back_the_new_encrypted_account_row() {
    let conn = shared_conn();
    let mut client = KeyClient::with_sqlite(
        Recorder {
            log: Arc::new(Mutex::new(Vec::new())),
            fail_register: true,
        },
        Arc::clone(&conn),
    )
    .unwrap();

    let error = client
        .create_account(
            MNEMONIC,
            PASS,
            Some("Failed registration"),
            None,
            MnemonicLanguage::En,
        )
        .unwrap_err();
    assert!(matches!(error, KeyClientError::Invalid(_)));

    let count: i64 = conn
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM majik_keys", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    assert!(client.list_own_accounts().is_empty());
}

#[test]
fn partial_repository_save_restores_the_encrypted_registry_snapshot() {
    let (mut client, store, fail_after_save, _) = fault_injected_client();
    let created = client
        .create_account(
            MNEMONIC,
            PASS,
            Some("Partial save"),
            None,
            MnemonicLanguage::En,
        )
        .unwrap();

    fail_after_save.store(true, Ordering::SeqCst);
    let error = client
        .add_account_keys(&created.id, &[KeyId::MlDsa65], MNEMONIC, PASS)
        .unwrap_err();
    assert!(matches!(error, KeyClientError::Storage(_)));

    assert!(!client.has_account_key(&created.id, KeyId::MlDsa65).unwrap());
    let stored = store.get_by_id(&created.id).unwrap().unwrap();
    let restored = MajikKey::from_json(&stored).unwrap();
    assert!(!restored.available_keys(None).contains(&KeyId::MlDsa65));
}

#[test]
fn partial_repository_remove_restores_the_durable_account_and_contact() {
    let (mut client, store, _, fail_after_remove) = fault_injected_client();
    let created = client
        .create_account(
            MNEMONIC,
            PASS,
            Some("Partial delete"),
            None,
            MnemonicLanguage::En,
        )
        .unwrap();

    fail_after_remove.store(true, Ordering::SeqCst);
    let error = client.remove_own_account(&created.id).unwrap_err();
    assert!(matches!(error, KeyClientError::Storage(_)));

    assert!(client.get_own_account_by_id(&created.id).is_some());
    assert!(store.exists(&created.id).unwrap());
    let stored = store.get_by_id(&created.id).unwrap().unwrap();
    assert_eq!(stored.label, "Partial delete");
}

#[test]
fn optional_registry_keys_and_live_keypair_handles_are_exposed() {
    let mut c = memory_client();
    let options = MajikKeyCreateOptions {
        mnemonic_language: Some(MnemonicLanguage::En),
        keys: vec![KeyId::MlKem1024, KeyId::MlDsa65],
        ..Default::default()
    };
    let created = c
        .create_account_with_options(MNEMONIC, PASS, Some("Extended"), None, &options)
        .unwrap();

    assert!(c
        .has_account_keys(&created.id, &[KeyId::MlKem1024, KeyId::MlDsa65])
        .unwrap());
    assert!(KeyClient::<NoHooks>::supported_key_ids().contains(&KeyId::MlDsa65));
    let inventory = c.list_account_keys(&created.id).unwrap();
    assert!(inventory.iter().any(|key| key.id == KeyId::MlKem1024));
    assert!(inventory.iter().any(|key| key.id == KeyId::MlDsa65));

    c.unlock_account(&created.id, PASS).unwrap();
    let pair = c.get_account_keypair(&created.id, KeyId::MlDsa65).unwrap();
    assert_eq!(pair.algorithm(), KeyId::MlDsa65);
    assert!(!pair.public().unwrap().is_empty());
    assert!(!pair.private().unwrap().is_empty());
}

#[test]
fn adding_registry_keys_persists_without_changing_the_account_lock_state() {
    let conn = shared_conn();
    let id = {
        let mut c = sqlite_client(&conn);
        c.create_account(MNEMONIC, PASS, None, None, MnemonicLanguage::En)
            .unwrap()
            .id
    };

    let mut c = sqlite_client(&conn);
    c.hydrate().unwrap();
    assert!(!c.is_account_unlocked(&id));
    let added = c
        .add_account_keys(&id, &[KeyId::MlKem1024, KeyId::MlDsa65], MNEMONIC, PASS)
        .unwrap();
    assert_eq!(added, vec![KeyId::MlKem1024, KeyId::MlDsa65]);
    assert!(!c.is_account_unlocked(&id));
    assert!(c
        .has_account_keys(&id, &[KeyId::MlKem1024, KeyId::MlDsa65])
        .unwrap());

    let mut restarted = sqlite_client(&conn);
    restarted.hydrate().unwrap();
    assert!(restarted
        .has_account_keys(&id, &[KeyId::MlKem1024, KeyId::MlDsa65])
        .unwrap());
}

#[test]
fn mjkkey_export_and_import_keep_accounts_locked() {
    let mut source = memory_client();
    let created = source
        .create_account(MNEMONIC, PASS, Some("Portable"), None, MnemonicLanguage::En)
        .unwrap();
    assert!(source.is_account_unlocked(&created.id));

    let bytes = source.export_account_mjkkey(&created.id).unwrap();
    assert!(!source.is_account_unlocked(&created.id));

    let mut destination = memory_client();
    let imported = destination.import_account_mjkkey(&bytes, None).unwrap();
    assert_eq!(imported.id, created.id);
    assert_eq!(imported.fingerprint, created.fingerprint);
    assert!(!destination.is_account_unlocked(&imported.id));
    assert!(destination.verify_passphrase(&imported.id, PASS).unwrap());
}

#[test]
fn locked_hydrated_account_can_update_passphrase_and_remains_locked() {
    let conn = shared_conn();
    let id = {
        let mut c = sqlite_client(&conn);
        c.create_account(MNEMONIC, PASS, None, None, MnemonicLanguage::En)
            .unwrap()
            .id
    };

    let mut hydrated = sqlite_client(&conn);
    hydrated.hydrate().unwrap();
    assert!(!hydrated.is_account_unlocked(&id));
    hydrated.update_passphrase(&id, PASS, PASS2).unwrap();
    assert!(!hydrated.is_account_unlocked(&id));
    assert!(hydrated.verify_passphrase(&id, PASS2).unwrap());
    assert!(!hydrated.verify_passphrase(&id, PASS).unwrap());
}

#[test]
fn passphrase_replacement_preserves_optional_registry_keys() {
    let mut c = memory_client();
    let options = MajikKeyCreateOptions {
        mnemonic_language: Some(MnemonicLanguage::En),
        keys: vec![KeyId::MlKem1024, KeyId::MlDsa65],
        ..Default::default()
    };
    let created = c
        .create_account_with_options(MNEMONIC, PASS, Some("Extended"), None, &options)
        .unwrap();
    let backup = c
        .export_account_mnemonic_backup(&created.id, MNEMONIC)
        .unwrap();

    c.lock_account(&created.id);
    c.replace_passphrase_with_options(&backup, MNEMONIC, PASS2, &created.id, None, &options)
        .unwrap();

    assert!(c
        .has_account_keys(&created.id, &[KeyId::MlKem1024, KeyId::MlDsa65])
        .unwrap());
    c.lock_account(&created.id);
    assert!(c.verify_passphrase(&created.id, PASS2).unwrap());
    assert!(!c.verify_passphrase(&created.id, PASS).unwrap());
}
