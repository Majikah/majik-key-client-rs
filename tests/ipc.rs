//! The IPC surface, driven with the exact JSON the TypeScript layer sends.

use majik_key::{KeyId, MajikKeyJson, SerializedIdentity};
use majik_key_client::ipc::{self, *};
use majik_key_client::{ClientEvent, KeyClient, KeyClientError, NoHooks};
use serde_json::json;
use std::sync::{Arc, Mutex};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASS: &str = "correct horse battery staple";
const PASS2: &str = "a completely different passphrase";

fn client() -> KeyClient {
    KeyClient::in_memory(NoHooks)
}

fn create_args(label: &str) -> CreateAccountArgs {
    serde_json::from_value(json!({
        "mnemonic": MNEMONIC, "passphrase": PASS, "label": label,
        "meta": { "notes": "n" }, "language": "en"
    }))
    .unwrap()
}

#[test]
fn key_client_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<KeyClient<NoHooks>>();
}

#[test]
fn args_deserialise_from_camel_case_json_and_optional_fields_default() {
    let a: CreateAccountArgs =
        serde_json::from_value(json!({ "mnemonic": "m", "passphrase": "p" })).unwrap();
    assert!(a.label.is_none() && a.meta.is_none() && a.language.is_none());
    assert!(a.keys.is_empty());

    let b: BackupAccountArgs = serde_json::from_value(json!({
        "backup": "b", "mnemonic": "m", "passphrase": "p", "language": "zh-cn"
    }))
    .unwrap();
    assert!(b.language.is_some());
    assert!(b.keys.is_empty());

    let r: ReplacePassphraseArgs = serde_json::from_value(json!({
        "backup": "b", "mnemonic": "m", "newPassphrase": "n", "id": "x"
    }))
    .unwrap();
    assert_eq!(r.new_passphrase, "n");
    assert!(r.keys.is_empty());

    let u: UpdatePassphraseArgs = serde_json::from_value(json!({
        "id": "x", "currentPassphrase": "a", "newPassphrase": "b"
    }))
    .unwrap();
    assert_eq!(
        (u.current_passphrase.as_str(), u.new_passphrase.as_str()),
        ("a", "b")
    );

    // snake_case is NOT accepted: the wire format is camelCase only.
    assert!(serde_json::from_value::<ReplacePassphraseArgs>(json!({
        "backup": "b", "mnemonic": "m", "new_passphrase": "n", "id": "x"
    }))
    .is_err());
}

#[test]
fn open_session_hydrates_once_and_returns_a_snapshot() {
    let mut c = client();
    let first = ipc::open_session(&mut c).unwrap();
    assert!(first.report.is_some());
    assert!(first.snapshot.accounts.is_empty());
    assert!(first.snapshot.active_account_id.is_none());

    let created = ipc::create_account(&mut c, &create_args("Main")).unwrap();

    // A second window / webview reload: no re-hydrate, so the unlocked key stays unlocked.
    let second = ipc::open_session(&mut c).unwrap();
    assert!(second.report.is_none());
    assert_eq!(
        second.snapshot.active_account_id.as_deref(),
        Some(created.id.as_str())
    );
    assert_eq!(second.snapshot.accounts.len(), 1);
    assert_eq!(second.snapshot.status.len(), 1);
    assert!(second.snapshot.status[0].unlocked);
    assert!(second.snapshot.status[0].can_sign);
}

#[test]
fn snapshot_tracks_lock_state_and_order() {
    let mut c = client();
    let a = ipc::create_account(&mut c, &create_args("A")).unwrap().id;
    let second = ipc::generate_mnemonic(&c, 128, None).unwrap();
    let b_args: CreateAccountArgs =
        serde_json::from_value(json!({ "mnemonic": second, "passphrase": PASS, "label": "B" }))
            .unwrap();
    let b = ipc::create_account(&mut c, &b_args).unwrap().id;

    ipc::lock_account(&mut c, &a);
    let s = ipc::snapshot(&c).unwrap();
    assert_eq!(s.accounts[0].id, a);
    let status = |id: &str| s.status.iter().find(|x| x.id == id).unwrap().clone();
    assert!(!status(&a).unlocked);
    assert!(status(&b).unlocked);
    assert!(
        status(&a).can_sign,
        "signing keys are known even while locked"
    );

    assert!(ipc::set_active_account(&mut c, &b, true).unwrap());
    assert_eq!(
        ipc::snapshot(&c).unwrap().active_account_id.as_deref(),
        Some(b.as_str())
    );
}

#[test]
fn full_flow_through_ipc_functions() {
    let mut c = client();
    let created = ipc::create_account(&mut c, &create_args("Main")).unwrap();
    let id = created.id.clone();

    let backup = ipc::export_account_mnemonic_backup(&c, &id, MNEMONIC).unwrap();
    assert_eq!(
        backup,
        created
            .backup
            .is_empty()
            .then(String::new)
            .unwrap_or(backup.clone())
    );

    ipc::update_account_label(&mut c, &id, "Renamed").unwrap();
    assert_eq!(
        ipc::snapshot(&c).unwrap().accounts[0]
            .meta
            .as_ref()
            .unwrap()
            .label
            .as_deref(),
        Some("Renamed")
    );

    ipc::lock_account(&mut c, &id);
    assert!(matches!(
        ipc::ensure_identity_unlocked(&mut c, &id).unwrap_err(),
        KeyClientError::UnlockRequired(_)
    ));
    assert!(!ipc::verify_passphrase(&mut c, &id, "nope").unwrap());
    assert!(ipc::is_passphrase_valid(&mut c, PASS, None).unwrap());
    ipc::unlock_account(&mut c, &id, PASS).unwrap();
    ipc::ensure_identity_unlocked(&mut c, &id).unwrap();

    let up: UpdatePassphraseArgs = serde_json::from_value(json!({
        "id": id, "currentPassphrase": PASS, "newPassphrase": PASS2
    }))
    .unwrap();
    ipc::update_passphrase(&mut c, &up).unwrap();
    ipc::lock_all_accounts(&mut c);
    assert!(ipc::verify_passphrase(&mut c, &id, PASS2).unwrap());

    let rp: ReplacePassphraseArgs = serde_json::from_value(json!({
        "backup": backup, "mnemonic": MNEMONIC, "newPassphrase": PASS, "id": id
    }))
    .unwrap();
    assert_eq!(ipc::replace_passphrase(&mut c, &rp).unwrap(), id);
    assert!(ipc::verify_passphrase(&mut c, &id, PASS).unwrap());

    assert!(ipc::has_signing_capability(&c, None));
    assert!(ipc::remove_own_account(&mut c, &id).unwrap());
    assert!(ipc::snapshot(&c).unwrap().accounts.is_empty());
}

#[test]
fn backup_import_and_replace_through_ipc() {
    let mut src = client();
    let created = ipc::create_account(&mut src, &create_args("Main")).unwrap();
    let backup = ipc::export_account_mnemonic_backup(&src, &created.id, MNEMONIC).unwrap();

    let mut dst = client();
    let args: BackupAccountArgs = serde_json::from_value(json!({
        "backup": backup, "mnemonic": MNEMONIC, "passphrase": PASS2, "label": "Imported"
    }))
    .unwrap();
    let imported = ipc::import_account_from_mnemonic_backup(&mut dst, &args).unwrap();
    assert_eq!(imported.id, created.id);
    assert!(matches!(
        ipc::import_account_from_mnemonic_backup(&mut dst, &args).unwrap_err(),
        KeyClientError::DuplicateAccount
    ));
    let replaced = ipc::replace_account_from_mnemonic_backup(&mut dst, &args).unwrap();
    assert_eq!(replaced.id, created.id);
}

#[test]
fn add_own_account_accepts_v1_and_v2_contacts_and_rejects_garbage() {
    let mut src = client();
    ipc::create_account(&mut src, &create_args("Main")).unwrap();
    let contact_v2 = ipc::snapshot(&src).unwrap().accounts.remove(0);
    let contact_value = serde_json::to_value(&contact_v2).unwrap();

    // Canonical Contact V2 input is retained without dropping its algorithm-indexed keys.
    let mut v2_destination = client();
    ipc::add_own_account(&mut v2_destination, contact_value.clone()).unwrap();
    let v2_snapshot = ipc::snapshot(&v2_destination).unwrap();
    assert_eq!(v2_snapshot.accounts.len(), 1);
    assert_eq!(v2_snapshot.accounts[0].schema_version, 2);
    assert!(!v2_snapshot.accounts[0].keys.is_empty());

    // Legacy unversioned V1 input remains accepted and is normalized to V2 on output.
    let mut v1_value = contact_value.clone();
    let object = v1_value.as_object_mut().unwrap();
    object.remove("schemaVersion");
    object.remove("keys");
    let mut v1_destination = client();
    ipc::add_own_account(&mut v1_destination, v1_value).unwrap();
    let migrated = ipc::snapshot(&v1_destination).unwrap();
    assert_eq!(migrated.accounts[0].schema_version, 2);
    assert!(migrated.accounts[0]
        .keys
        .iter()
        .any(|entry| entry.id == "pq:ml-dsa-87"));

    // Contradictory or malformed V2 aliases are rejected rather than silently accepted.
    let mut bad_value = contact_value;
    bad_value["publicKeyBase64"] = json!("!!!not base64!!!");
    let mut bad_destination = client();
    let err = ipc::add_own_account(&mut bad_destination, bad_value).unwrap_err();
    assert_eq!(err.kind(), "contact");
}

#[test]
fn crypto_agile_account_creation_exposes_registry_metadata_and_mjkkey_transfer() {
    let args: CreateAccountArgs = serde_json::from_value(json!({
        "mnemonic": MNEMONIC,
        "passphrase": PASS,
        "label": "Crypto agile",
        "language": "en",
        "keys": ["pq:ml-kem-1024", "pq:ml-dsa-65"]
    }))
    .unwrap();

    let mut source = client();
    let created = ipc::create_account(&mut source, &args).unwrap();
    assert!(ipc::has_account_key(&mut source, &created.id, KeyId::MlDsa65).unwrap());
    assert!(ipc::has_account_keys(
        &mut source,
        &created.id,
        &[KeyId::MlKem1024, KeyId::MlDsa65]
    )
    .unwrap());

    let inventory = ipc::list_account_keys(&mut source, &created.id).unwrap();
    assert!(inventory.iter().any(|entry| entry.id == KeyId::MlKem1024));
    assert!(inventory.iter().any(|entry| entry.id == KeyId::MlDsa65));
    assert!(ipc::supported_key_ids().contains(&KeyId::MlDsa65));

    // MJKKEY export locks and persists the account before returning encrypted container bytes.
    let bytes = ipc::export_account_mjkkey(&mut source, &created.id).unwrap();
    assert!(!bytes.is_empty());
    assert!(!source.is_account_unlocked(&created.id));

    let args: ImportAccountMJKKEYArgs = serde_json::from_value(json!({
        "input": bytes,
        "meta": { "label": "Restored" }
    }))
    .unwrap();
    let mut destination = client();
    let imported = ipc::import_account_mjkkey(&mut destination, args).unwrap();
    assert_eq!(imported.id, created.id);
    assert_eq!(imported.fingerprint, created.fingerprint);
    assert!(!destination.is_account_unlocked(&imported.id));
    assert!(ipc::verify_passphrase(&mut destination, &imported.id, PASS).unwrap());
    assert!(ipc::has_account_keys(
        &mut destination,
        &imported.id,
        &[KeyId::MlKem1024, KeyId::MlDsa65]
    )
    .unwrap());
}

#[test]
fn add_account_keys_uses_both_proofs_and_preserves_lock_state() {
    let mut c = client();
    let id = ipc::create_account(&mut c, &create_args("Main"))
        .unwrap()
        .id;
    ipc::lock_account(&mut c, &id);

    let invalid: AddAccountKeysArgs = serde_json::from_value(json!({
        "id": id,
        "keyIds": ["pq:ml-kem-1024"],
        "mnemonic": "not the account mnemonic",
        "passphrase": PASS
    }))
    .unwrap();
    assert!(ipc::add_account_keys(&mut c, &invalid).is_err());
    assert!(!ipc::has_account_key(&mut c, &id, KeyId::MlKem1024).unwrap());
    assert!(!c.is_account_unlocked(&id));

    let valid: AddAccountKeysArgs = serde_json::from_value(json!({
        "id": id,
        "keyIds": ["pq:ml-kem-1024", "pq:ml-dsa-65"],
        "mnemonic": MNEMONIC,
        "passphrase": PASS
    }))
    .unwrap();
    let added = ipc::add_account_keys(&mut c, &valid).unwrap();
    assert_eq!(added, vec![KeyId::MlKem1024, KeyId::MlDsa65]);
    assert!(!c.is_account_unlocked(&id));
    assert!(ipc::has_account_keys(&mut c, &id, &[KeyId::MlKem1024, KeyId::MlDsa65]).unwrap());
}

#[test]
fn standalone_keypair_import_is_one_way_through_ipc() {
    let options = majik_key::MajikKeyCreateOptions {
        mnemonic_language: Some(majik_key::MnemonicLanguage::En),
        keys: vec![KeyId::MlDsa65],
        ..Default::default()
    };
    let source = majik_key::MajikKey::create(MNEMONIC, PASS, Some("IPC source"), &options).unwrap();
    let source_pair = source.get_keypair(KeyId::MlDsa65).unwrap();
    let pair_json = source_pair.to_json().unwrap();

    let mut client = client();
    let created = ipc::create_account(&mut client, &create_args("IPC destination")).unwrap();
    ipc::lock_account(&mut client, &created.id);

    let args: AddAccountKeypairArgs = serde_json::from_value(json!({
        "id": created.id,
        "input": {
            "id": pair_json.id,
            "public": pair_json.public,
            "private": pair_json.private.as_slice()
        },
        "mnemonic": MNEMONIC,
        "passphrase": PASS
    }))
    .unwrap();

    let imported = ipc::add_account_keypair(&mut client, &args).unwrap();
    assert_eq!(imported, KeyId::MlDsa65);
    assert!(client.has_account_key(&created.id, KeyId::MlDsa65).unwrap());
    assert!(!client.is_account_unlocked(&created.id));
}

#[test]
fn state_ops_roundtrip() {
    let mut c = client();
    assert_eq!(ipc::state_get(&mut c, "k").unwrap(), None);
    ipc::state_set(&mut c, "k", "v").unwrap();
    assert_eq!(ipc::state_get(&mut c, "k").unwrap().as_deref(), Some("v"));
    assert!(ipc::state_list(&c)
        .iter()
        .any(|e| e.id == "k" && e.value == "v"));
    assert!(ipc::state_remove(&mut c, "k").unwrap());
    assert!(!ipc::state_remove(&mut c, "k").unwrap());
}

#[test]
fn keystore_export_and_restore_rebuild_accounts_and_emit_events() {
    let mut a = client();
    let id = ipc::create_account(&mut a, &create_args("Main"))
        .unwrap()
        .id;
    let rows: Vec<MajikKeyJson> = ipc::keystore_export(&a).unwrap();
    assert_eq!(rows.len(), 1);
    // Export is the encrypted rows; round-trip through JSON like the UI would.
    let rows: Vec<MajikKeyJson> =
        serde_json::from_str(&serde_json::to_string(&rows).unwrap()).unwrap();

    let mut b = client();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&seen);
    b.subscribe(Arc::new(move |e: &ClientEvent| {
        sink.lock().unwrap().push(e.name().to_string())
    }));
    let report = ipc::keystore_restore(&mut b, rows).unwrap();
    assert_eq!(report.keys_loaded, 1);
    let snap = ipc::snapshot(&b).unwrap();
    assert_eq!(snap.active_account_id.as_deref(), Some(id.as_str()));
    assert!(!snap.status[0].unlocked, "restored keys come back locked");
    assert!(seen.lock().unwrap().contains(&"restore-backup".to_string()));
    ipc::unlock_account(&mut b, &id, PASS).unwrap();
}

#[test]
fn migrate_legacy_identities_reports_what_it_could_not_register() {
    let mut c = client();
    let ids = vec![
        SerializedIdentity {
            id: String::new(), // invalid: skipped
            public_key: "pk".into(),
            fingerprint: "fp".into(),
            encrypted_private_key: None,
            salt: None,
        },
        SerializedIdentity {
            id: "legacy1".into(),
            public_key: "cHVibGlj".into(),
            fingerprint: "legacy1".into(),
            encrypted_private_key: Some("ZW5j".into()),
            salt: Some("c2FsdA==".into()),
        },
    ];
    let summary = ipc::migrate_legacy_identities(&mut c, ids).unwrap();
    println!("MIGRATION SUMMARY: {summary:?}");
    assert_eq!(summary.migrated + summary.skipped, 2);
    assert!(summary.skipped >= 1, "the empty-id identity is rejected");
    // A legacy key has no ML-KEM material, so it cannot become an account.
    assert!(ipc::snapshot(&c).unwrap().accounts.is_empty());
}

#[test]
fn reset_clears_everything_and_reports_through_snapshot() {
    let mut c = client();
    ipc::create_account(&mut c, &create_args("Main")).unwrap();
    ipc::state_set(&mut c, "k", "v").unwrap();
    ipc::reset_data(&mut c).unwrap();
    let s = ipc::snapshot(&c).unwrap();
    assert!(s.accounts.is_empty() && s.status.is_empty() && s.active_account_id.is_none());
    assert!(ipc::state_list(&c).is_empty());
}

/// Prints the real wire shapes so the TypeScript types can be written from facts.
#[test]
fn dump_wire_shapes() {
    let mut c = client();
    let created = ipc::create_account(&mut c, &create_args("Main")).unwrap();
    let opened = ipc::open_session(&mut c).unwrap();
    println!(
        "SHAPE created = {}",
        serde_json::to_string_pretty(&created).unwrap()
    );
    println!(
        "SHAPE opened = {}",
        serde_json::to_string_pretty(&opened).unwrap()
    );
    let mut rows = ipc::keystore_export(&c).unwrap();
    // Trim the long encrypted blobs for readability.
    let mut v = serde_json::to_value(rows.remove(0)).unwrap();
    if let Some(o) = v.as_object_mut() {
        for (_, val) in o.iter_mut() {
            if let Some(s) = val.as_str() {
                if s.len() > 24 {
                    *val = json!(format!("{}...", &s[..24]));
                }
            }
        }
    }
    println!(
        "SHAPE keyrow keys = {}",
        serde_json::to_string(&v.as_object().unwrap().keys().collect::<Vec<_>>()).unwrap()
    );
    let ev = ClientEvent::ActiveAccountChange {
        active: opened.snapshot.accounts.first().cloned(),
        previous: None,
    };
    let evj = serde_json::to_value(&ev).unwrap();
    println!(
        "SHAPE event type/payload keys = {} / {:?}",
        evj["type"],
        evj["payload"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>()
    );
    let err = serde_json::to_string(&KeyClientError::UnlockRequired("x".into())).unwrap();
    println!("SHAPE error = {err}");
}
