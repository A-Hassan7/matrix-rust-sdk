//! Tests for [`Recovery::restore_missing_backup()`].
//!
//! They use a small homeserver which remembers account data and backups,
//! because the method is about what is left on the homeserver if it's
//! interrupted, or if multiple devices use it.
//!
//! [`Recovery::restore_missing_backup()`]: matrix_sdk::encryption::recovery::Recovery::restore_missing_backup

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use assert_matches::assert_matches;
use matrix_sdk::{
    Client, SessionMeta,
    authentication::matrix::MatrixSession,
    config::RequestConfig,
    encryption::{
        EncryptionSettings,
        backups::BackupState,
        recovery::{
            MissingBackupOutcome::{
                self, BackupExists, BackupsDisabled, KeyNotStored, KeyUnknown, Restored,
            },
            RecoveryError,
        },
        secret_storage::SecretStorageError,
    },
    test_utils::client::mock_session_tokens,
};
use matrix_sdk_base::crypto::{
    DecryptionSettings, TrustRequirement,
    olm::{InboundGroupSession, OutboundGroupSession, SenderData},
    secret_storage::SecretStorageKey,
    store::types::BackupDecryptionKey,
    types::{EventEncryptionAlgorithm, RoomKeyBackupInfo},
};
use matrix_sdk_test::async_test;
use ruma::{OwnedDeviceId, RoomId, owned_user_id, room_id, serde::Raw};
use serde_json::{Value, json};
use tempfile::tempdir;
use vodozemac::{Curve25519PublicKey, Curve25519SecretKey, Ed25519SecretKey, olm::IdentityKeys};
use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::any};

const BACKUP_KEY: &str = "m.megolm_backup.v1";
const KEY_BACKUP: &str = "m.key_backup";
const KEY_BACKUP_UNSTABLE: &str = "m.org.matrix.custom.backup_disabled";

fn room() -> &'static RoomId {
    room_id!("!room:localhost")
}

/// When the connection of a device breaks.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cut {
    /// The homeserver doesn't see the request.
    BeforeRequest,
    /// The homeserver handles the request, but the device doesn't see the
    /// response.
    BeforeResponse,
}

#[derive(Default)]
struct Backup {
    version: String,
    auth_data: Value,
    /// The room keys by session ID.
    keys: BTreeMap<String, Value>,
}

type Hook = Box<dyn FnOnce(&mut State) + Send>;

#[derive(Default)]
struct State {
    account_data: BTreeMap<String, Value>,
    backups: Vec<Backup>,
    /// The version of the last backup. Versions are never used again.
    last_version: usize,
    /// The requests that change something, except for keys of devices.
    writes: Vec<String>,

    /// Answers to give instead of the usual ones, for requests whose method and
    /// path contain the string.
    overrides: Vec<(String, ResponseTemplate)>,
    /// Break the connection after this many requests.
    cut_after: Option<(usize, Cut)>,
    was_cut: bool,
    /// A device doesn't see the backups of others until it created this
    /// many, as if it had asked at the same time as the other device.
    blind_until_created: usize,
    created_by: BTreeMap<String, usize>,
    /// Answer this many requests for the stored key, and the next one for the
    /// backup, as if there was none.
    hide_key: usize,
    hide_next_backup: bool,
    /// What happens right after the homeserver answered that there is no
    /// backup, answered with a backup, or created one, but before the device
    /// knows.
    after_no_backup: Option<Hook>,
    after_backup: Option<Hook>,
    after_create: Option<Hook>,
    /// How long the next answer with a backup takes.
    delay_next_backup: Duration,
    /// How long the answers without a backup take.
    delay_no_backup: Duration,
    /// Create backups for this many requests without answering them.
    lose_create_answers: usize,
    /// Lose the next request that creates a backup or stores the key. This is
    /// what happens before the device notices.
    lose_create_request: Option<Hook>,
    lose_key_request: Option<Hook>,
    allow_delete: bool,
    /// Add another backup with the same key right before the next upload.
    replace_backup_on_upload: bool,
}

fn not_found(message: &str) -> ResponseTemplate {
    ResponseTemplate::new(404).set_body_json(json!({ "errcode": "M_NOT_FOUND", "error": message }))
}

fn gateway_timeout() -> ResponseTemplate {
    ResponseTemplate::new(504).set_body_string("Gateway timeout")
}

impl State {
    fn add_backup(&mut self, auth_data: Value) -> String {
        self.last_version += 1;
        let version = self.last_version.to_string();
        self.backups.push(Backup { version: version.clone(), auth_data, ..Default::default() });

        version
    }

    fn respond(&mut self, request: &Request) -> ResponseTemplate {
        let cut = match &mut self.cut_after {
            Some((0, cut)) => Some(*cut),
            Some((remaining, _)) => {
                *remaining -= 1;
                None
            }
            None => None,
        };

        if let Some(cut) = cut {
            // Only the first request can still reach the homeserver.
            if cut == Cut::BeforeResponse && !self.was_cut {
                self.handle(request);
            }

            self.was_cut = true;
            return gateway_timeout();
        }

        self.handle(request)
    }

    fn handle(&mut self, request: &Request) -> ResponseTemplate {
        let method = request.method.as_str();
        let path = request
            .url
            .path()
            .replace("%2F", "/")
            .replace("%2B", "+")
            .replace("%3A", ":")
            .replace("%21", "!");
        let name = format!("{method} {path}");
        let token = request.headers.get("authorization").unwrap().to_str().unwrap().to_owned();
        let body = || serde_json::from_slice::<Value>(&request.body).unwrap();

        if let Some((_, response)) =
            self.overrides.iter().find(|(pattern, _)| name.contains(pattern))
        {
            return response.clone();
        }

        if let Some((_, event_type)) = path.split_once("/account_data/") {
            if method == "PUT"
                && event_type == BACKUP_KEY
                && let Some(hook) = self.lose_key_request.take()
            {
                hook(self);
                return gateway_timeout();
            }

            return if method == "PUT" {
                self.writes.push(format!("PUT {event_type}"));
                self.account_data.insert(event_type.to_owned(), body());
                ResponseTemplate::new(200).set_body_json(json!({}))
            } else if event_type == BACKUP_KEY && self.hide_key > 0 {
                self.hide_key -= 1;
                not_found("Account data not found.")
            } else {
                match self.account_data.get(event_type) {
                    Some(content) => ResponseTemplate::new(200).set_body_json(content),
                    None => not_found("Account data not found."),
                }
            };
        }

        if path.ends_with("/room_keys/version") {
            if method == "POST" {
                if let Some(hook) = self.lose_create_request.take() {
                    hook(self);
                    return gateway_timeout();
                }

                self.writes.push("POST backup".to_owned());
                *self.created_by.entry(token).or_default() += 1;
                let version = self.add_backup(body());

                if let Some(hook) = self.after_create.take() {
                    hook(self);
                }

                if self.lose_create_answers > 0 {
                    self.lose_create_answers -= 1;
                    return gateway_timeout();
                }

                // Give the other device time to create a backup as well.
                let delay = if self.blind_until_created > 0 { 400 } else { 0 };

                return ResponseTemplate::new(200)
                    .set_body_json(json!({ "version": version }))
                    .set_delay(Duration::from_millis(delay));
            }

            if std::mem::take(&mut self.hide_next_backup) {
                return not_found("No current backup version");
            }

            let created = self.created_by.get(&token).copied().unwrap_or_default();

            let visible = self.backups.last().filter(|_| created >= self.blind_until_created);

            let Some(backup) = visible else {
                if let Some(hook) = self.after_no_backup.take() {
                    hook(self);
                }

                return not_found("No current backup version").set_delay(self.delay_no_backup);
            };

            let mut response = backup.auth_data.clone();
            response["version"] = json!(backup.version);
            response["count"] = json!(backup.keys.len());
            response["etag"] = json!("etag");

            if let Some(hook) = self.after_backup.take() {
                hook(self);
            }

            return ResponseTemplate::new(200)
                .set_body_json(response)
                .set_delay(std::mem::take(&mut self.delay_next_backup));
        }

        if let Some((_, path)) = path.split_once("/room_keys/keys") {
            let version = request.url.query_pairs().find(|(name, _)| name == "version").unwrap().1;

            if method == "PUT" && std::mem::take(&mut self.replace_backup_on_upload) {
                let auth_data = self.backups.last().unwrap().auth_data.clone();
                self.add_backup(auth_data);
            }

            let Some(backup) = self.backups.last_mut() else {
                return not_found("Unknown backup version");
            };
            let current = backup.version.clone();

            if method == "GET" {
                let session_id =
                    path.strip_prefix(&format!("/{}/", room())).expect("unexpected room");

                return match backup.keys.get(session_id) {
                    Some(key) => ResponseTemplate::new(200).set_body_json(key),
                    None => not_found("No room key found"),
                };
            }

            if version != current {
                return ResponseTemplate::new(403).set_body_json(json!({
                    "errcode": "M_WRONG_ROOM_KEYS_VERSION",
                    "error": "Wrong backup version.",
                    "current_version": current,
                }));
            }

            for room in body()["rooms"].as_object().unwrap().values() {
                for (session_id, key) in room["sessions"].as_object().unwrap() {
                    backup.keys.insert(session_id.to_owned(), key.to_owned());
                }
            }

            return ResponseTemplate::new(200)
                .set_body_json(json!({ "count": backup.keys.len(), "etag": "etag" }));
        }

        if method == "DELETE" {
            assert!(self.allow_delete, "Nothing may be deleted");
            self.backups.retain(|backup| !path.ends_with(&format!("/{}", backup.version)));

            return ResponseTemplate::new(200).set_body_json(json!({}));
        }

        if path.ends_with("/keys/query") {
            return ResponseTemplate::new(200).set_body_json(json!({ "device_keys": {} }));
        }

        if path.ends_with("/keys/upload") {
            return ResponseTemplate::new(200)
                .set_body_json(json!({ "one_time_key_counts": { "signed_curve25519": 50 } }));
        }

        ResponseTemplate::new(404)
    }
}

struct Homeserver {
    server: MockServer,
    state: Arc<Mutex<State>>,
}

impl Homeserver {
    async fn new() -> Self {
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(State::default()));

        Mock::given(any())
            .respond_with({
                let state = state.clone();
                move |request: &Request| state.lock().unwrap().respond(request)
            })
            .mount(&server)
            .await;

        Self { server, state }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Log in with the given device, or restart it if it has a store.
    async fn device(&self, name: &str, store: Option<&Path>, auto_enable_backups: bool) -> Client {
        let requests = RequestConfig::new().disable_retry();
        let client = self.starting_device(name, store, auto_enable_backups, requests).await;
        client.encryption().wait_for_e2ee_initialization_tasks().await;

        client
    }

    /// Like [`Homeserver::device()`], but the device might still be starting.
    async fn starting_device(
        &self,
        name: &str,
        store: Option<&Path>,
        auto_enable_backups: bool,
        requests: RequestConfig,
    ) -> Client {
        let mut builder = Client::builder()
            .homeserver_url(self.server.uri())
            .server_versions([ruma::api::MatrixVersion::V1_12])
            .request_config(requests.timeout(Duration::from_secs(5)))
            .with_encryption_settings(EncryptionSettings {
                auto_enable_backups,
                ..Default::default()
            });

        if let Some(path) = store {
            builder = builder.sqlite_store(path, None);
        }

        let client = builder.build().await.unwrap();
        let mut tokens = mock_session_tokens();
        tokens.access_token = name.to_owned();

        client
            .restore_session(MatrixSession {
                meta: SessionMeta {
                    user_id: owned_user_id!("@alice:localhost"),
                    device_id: OwnedDeviceId::from(name),
                },
                tokens,
            })
            .await
            .unwrap();

        client
    }

    /// Lose all backups.
    fn lose_backups(&self) {
        let mut state = self.state();
        state.backups.clear();
        state.writes.clear();
    }

    fn reconnect(&self) {
        let mut state = self.state();
        state.cut_after = None;
        state.was_cut = false;
        state.overrides.clear();
    }

    /// Let another device create a backup with a key of its own and store the
    /// key.
    ///
    /// Returns a function that makes this happen, for now everything stays as
    /// it is.
    async fn backup_of_another_device(&self, code: &str) -> Hook {
        let (account_data, backups) = {
            let mut state = self.state();
            (state.account_data.clone(), std::mem::take(&mut state.backups))
        };

        let other = self.device("OTHER", None, false).await;
        other.encryption().backups().create().await.unwrap();
        let store = other.encryption().secret_storage().open_secret_store(code).await.unwrap();
        store.export_secrets().await.unwrap();

        let mut state = self.state();
        let stored_key = state.account_data[BACKUP_KEY].clone();
        let auth_data = state.backups.pop().unwrap().auth_data;
        state.account_data = account_data;
        state.backups = backups;
        state.writes.clear();

        Box::new(move |state| {
            state.account_data.insert(BACKUP_KEY.to_owned(), stored_key);
            state.add_backup(auth_data);
        })
    }

    fn override_response(&self, pattern: &str, response: ResponseTemplate) {
        self.state().overrides.push((pattern.to_owned(), response));
    }

    fn writes(&self) -> Vec<String> {
        self.state().writes.clone()
    }

    /// Check that the key in secret storage is the one of the current backup.
    async fn assert_code_fits_backup(&self, device: &Client, code: &str) {
        let store = device.encryption().secret_storage().open_secret_store(code).await.unwrap();
        let key = store.get_secret(BACKUP_KEY).await.unwrap().expect("There should be a key");
        let info: RoomKeyBackupInfo =
            serde_json::from_value(self.state().backups.last().unwrap().auth_data.clone()).unwrap();

        assert!(
            BackupDecryptionKey::from_base64(&key).unwrap().backup_key_matches(&info),
            "The key in secret storage should fit the current backup"
        );
    }

    fn assert_backed_up(&self, messages: &[&OldMessage]) {
        let state = self.state();
        let backed_up: BTreeSet<_> = state.backups.last().unwrap().keys.keys().collect();

        for message in messages {
            assert!(backed_up.contains(&message.session_id), "All room keys should be backed up");
        }
    }

    /// Check that a new device can read the message, using only the code.
    async fn assert_new_device_can_read(&self, code: &str, message: &OldMessage) {
        let device = self.device("NEWDEVICE", None, false).await;
        assert!(!message.can_be_read_by(&device).await);

        device.encryption().recovery().recover(code).await.unwrap();
        device.encryption().backups().download_room_key(room(), &message.session_id).await.unwrap();

        assert!(message.can_be_read_by(&device).await, "A new device should read old messages");
    }
}

/// A message in a room, encrypted with a session of its own.
struct OldMessage {
    session_id: String,
    event: Value,
}

impl OldMessage {
    /// Create a message which the given device can read.
    async fn received_by(device: &Client) -> Self {
        let signing_key = Ed25519SecretKey::new().public_key();
        let identity_keys = IdentityKeys {
            ed25519: signing_key,
            curve25519: Curve25519PublicKey::from(&Curve25519SecretKey::new()),
        };
        let outbound = OutboundGroupSession::new(
            "SENDER".into(),
            Arc::new(identity_keys),
            room(),
            matrix_sdk_base::crypto::EncryptionSettings::default(),
        )
        .unwrap();
        let inbound = InboundGroupSession::new(
            outbound.sender_key(),
            signing_key,
            room(),
            &outbound.session_key().await,
            SenderData::unknown(),
            None,
            EventEncryptionAlgorithm::MegolmV1AesSha2,
            None,
            false,
        )
        .unwrap();

        device
            .olm_machine_for_testing()
            .await
            .as_ref()
            .unwrap()
            .store()
            .import_exported_room_keys(vec![inbound.export().await], |_, _| ())
            .await
            .unwrap();

        let content = Raw::from_json_string(
            json!({ "msgtype": "m.text", "body": "an old message" }).to_string(),
        )
        .unwrap();
        let content = outbound.encrypt("m.room.message", &content).await.content;

        Self {
            session_id: outbound.session_id().to_owned(),
            event: json!({
                "type": "m.room.encrypted",
                "event_id": "$event",
                "sender": "@bob:localhost",
                "origin_server_ts": 1,
                "content": content,
            }),
        }
    }

    async fn can_be_read_by(&self, device: &Client) -> bool {
        let settings =
            DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };
        let event = Raw::from_json_string(self.event.to_string()).unwrap();

        device
            .olm_machine_for_testing()
            .await
            .as_ref()
            .unwrap()
            .decrypt_room_event(&event, room(), &settings)
            .await
            .is_ok_and(|event| event.event.json().get().contains("an old message"))
    }
}

async fn restore(device: &Client, code: &str) -> Result<MissingBackupOutcome, RecoveryError> {
    device.encryption().recovery().restore_missing_backup(code).await
}

async fn stored_secret(device: &Client, code: &str, name: &str) -> Option<String> {
    let store = device.encryption().secret_storage().open_secret_store(code).await.unwrap();
    store.get_secret(name).await.unwrap()
}

/// Set up recovery and upload the key of a message.
async fn set_up_recovery(homeserver: &Homeserver, device: &Client) -> (String, OldMessage) {
    let message = OldMessage::received_by(device).await;
    let recovery = device.encryption().recovery();
    let code = recovery.enable().wait_for_backups_to_upload().await.unwrap();

    homeserver.assert_backed_up(&[&message]);
    homeserver.state().writes.clear();

    (code, message)
}

/// Remove the key of the backup from secret storage.
fn forget_stored_key(homeserver: &Homeserver) {
    homeserver.state().account_data.insert(BACKUP_KEY.to_owned(), json!({ "encrypted": {} }));
}

#[async_test]
async fn test_missing_backup_is_restored_with_the_same_code() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, old_message) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();

    // More keys than fit into one request.
    let mut messages = vec![old_message];
    for _ in 0..120 {
        messages.push(OldMessage::received_by(&device).await);
    }

    assert_matches!(restore(&device, &code).await, Ok(Restored));

    assert_eq!(homeserver.writes(), ["POST backup"]);
    assert_eq!(device.encryption().backups().state(), BackupState::Enabled);
    homeserver.assert_backed_up(&messages.iter().collect::<Vec<_>>());
    homeserver.assert_code_fits_backup(&device, &code).await;
    homeserver.assert_new_device_can_read(&code, &messages[0]).await;

    // Doing it again doesn't change anything.
    assert_matches!(restore(&device, &code).await, Ok(BackupExists));
    assert_eq!(homeserver.writes(), ["POST backup"]);
}

#[async_test]
async fn test_missing_backup_is_restored_after_the_device_noticed() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, old_message) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();

    // The homeserver refuses a new room key, so the device disables backups.
    let new_message = OldMessage::received_by(&device).await;
    device.encryption().backups().wait_for_steady_state().await.unwrap_err();
    assert_eq!(device.encryption().backups().state(), BackupState::Unknown);

    assert_matches!(restore(&device, &code).await, Ok(Restored));

    homeserver.assert_backed_up(&[&old_message, &new_message]);
    homeserver.assert_new_device_can_read(&code, &old_message).await;
}

#[async_test]
async fn test_missing_backup_is_restored_without_a_stored_key() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, old_message) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();
    forget_stored_key(&homeserver);

    assert_matches!(restore(&device, &code).await, Ok(Restored));

    // The key has to be stored first. Otherwise nobody would know the key of
    // the backup if the device stopped in between.
    assert_eq!(homeserver.writes(), ["PUT m.megolm_backup.v1", "POST backup"]);
    homeserver.assert_code_fits_backup(&device, &code).await;
    homeserver.assert_new_device_can_read(&code, &old_message).await;
}

#[async_test]
async fn test_existing_backup_is_left_alone() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, _) = set_up_recovery(&homeserver, &device).await;

    assert_matches!(restore(&device, &code).await, Ok(BackupExists));
    assert!(homeserver.writes().is_empty());

    // Also if the key of the backup is unknown.
    let other = homeserver.device("OTHER", None, false).await;
    other.encryption().backups().create().await.unwrap();
    homeserver.state().writes.clear();

    assert_matches!(restore(&device, &code).await, Ok(KeyUnknown));
    assert!(homeserver.writes().is_empty());
}

#[async_test]
async fn test_key_of_the_backup_is_stored_later() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, old_message) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();

    // This creates a backup with a new key, but doesn't store the key.
    device.encryption().backups().create().await.unwrap();
    homeserver.state().writes.clear();

    homeserver.override_response("PUT /_matrix/client/v3/user/", gateway_timeout());
    assert_matches!(restore(&device, &code).await, Ok(KeyNotStored));
    assert!(homeserver.writes().is_empty());

    homeserver.reconnect();
    let old_key = stored_secret(&device, &code, BACKUP_KEY).await;
    assert_matches!(restore(&device, &code).await, Ok(BackupExists));

    // The replaced key is still there under another name.
    let replaced_key = "org.matrix.rust-sdk.replaced_backup_key.2";
    assert_eq!(
        homeserver.writes(),
        [format!("PUT {replaced_key}"), "PUT m.megolm_backup.v1".to_owned()]
    );
    assert!(old_key.is_some());
    assert_eq!(stored_secret(&device, &code, replaced_key).await, old_key);

    homeserver.assert_backed_up(&[&old_message]);
    homeserver.assert_code_fits_backup(&device, &code).await;
    homeserver.assert_new_device_can_read(&code, &old_message).await;
}

#[async_test]
async fn test_nothing_is_created_if_backups_are_switched_off() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, _) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();

    homeserver.state().account_data.insert(KEY_BACKUP.to_owned(), json!({ "enabled": false }));
    assert_matches!(restore(&device, &code).await, Ok(BackupsDisabled));

    // The unstable event, which counts if there is no stable one.
    homeserver.state().account_data.remove(KEY_BACKUP);
    homeserver
        .state()
        .account_data
        .insert(KEY_BACKUP_UNSTABLE.to_owned(), json!({ "disabled": true }));
    assert_matches!(restore(&device, &code).await, Ok(BackupsDisabled));

    // We can't tell if we don't understand the event, or don't get it.
    homeserver.state().account_data.insert(KEY_BACKUP.to_owned(), json!({ "enabled": "maybe" }));
    assert_matches!(restore(&device, &code).await, Err(_));

    homeserver.state().account_data.insert(KEY_BACKUP.to_owned(), json!({ "enabled": true }));
    homeserver.override_response("/account_data/m.key_backup", ResponseTemplate::new(404));
    assert_matches!(restore(&device, &code).await, Err(_));

    assert!(homeserver.writes().is_empty());

    // It only failed because of the above.
    homeserver.reconnect();
    assert_matches!(restore(&device, &code).await, Ok(Restored));
}

#[async_test]
async fn test_nothing_is_created_with_a_wrong_code() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, _) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();

    for wrong_code in [SecretStorageKey::new().to_base58(), "not a code".to_owned()] {
        assert_matches!(
            restore(&device, &wrong_code).await,
            Err(RecoveryError::SecretStorage(SecretStorageError::SecretStorageKey(_)))
        );
    }

    assert!(homeserver.writes().is_empty());

    assert_matches!(restore(&device, &code).await, Ok(Restored));
    homeserver.assert_code_fits_backup(&device, &code).await;
}

#[async_test]
async fn test_nothing_is_created_if_the_answer_is_unclear() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, _) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();

    let error = |status, code| {
        ResponseTemplate::new(status).set_body_json(json!({ "errcode": code, "error": "" }))
    };

    for answer in [
        ResponseTemplate::new(404),
        ResponseTemplate::new(404).set_body_string("<html>Not found</html>"),
        ResponseTemplate::new(404).set_body_json(json!({})),
        error(404, "M_UNRECOGNIZED"),
        error(404, "M_UNKNOWN"),
        error(502, "M_NOT_FOUND"),
        error(500, "M_UNKNOWN"),
        error(403, "M_FORBIDDEN"),
        ResponseTemplate::new(200).set_body_json(json!({})),
        // Longer than the timeout of the request.
        not_found("No current backup version").set_delay(Duration::from_secs(8)),
    ] {
        homeserver.override_response("GET /_matrix/client/v3/room_keys/version", answer);
        assert_matches!(restore(&device, &code).await, Err(_));
        homeserver.reconnect();
    }

    // The same if secret storage can't be read.
    homeserver.override_response("/account_data/m.megolm_backup.v1", ResponseTemplate::new(404));
    assert_matches!(restore(&device, &code).await, Err(_));
    homeserver.reconnect();

    assert!(homeserver.writes().is_empty());

    // It only failed because of the above.
    assert_matches!(restore(&device, &code).await, Ok(Restored));
}

#[async_test]
async fn test_nothing_happens_without_a_connection() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, _) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();

    // At the first request, at the one that opens secret storage, and at the
    // one for the stored key. None of them may look like a wrong code.
    for requests in 0..4 {
        homeserver.state().cut_after = Some((requests, Cut::BeforeRequest));
        assert_matches!(restore(&device, &code).await, Err(RecoveryError::Sdk(_)));
        homeserver.reconnect();
    }

    homeserver.override_response("/_matrix/", not_found("").set_delay(Duration::from_secs(8)));
    assert_matches!(restore(&device, &code).await, Err(RecoveryError::Sdk(_)));
    assert!(homeserver.writes().is_empty());

    homeserver.reconnect();
    assert_matches!(restore(&device, &code).await, Ok(Restored));
    homeserver.assert_code_fits_backup(&device, &code).await;
}

/// Break the connection at every request, and then try again.
async fn cut_off_at_every_step(stored_key: bool, restart: bool, cut: Cut) {
    let mut steps = 0;

    loop {
        let directory = tempdir().unwrap();
        let homeserver = Homeserver::new().await;
        let mut device = homeserver.device("DEVICE", Some(directory.path()), false).await;
        let (code, old_message) = set_up_recovery(&homeserver, &device).await;

        homeserver.lose_backups();
        if !stored_key {
            forget_stored_key(&homeserver);
        }

        homeserver.state().cut_after = Some((steps, cut));
        let result = restore(&device, &code).await;

        assert!(
            matches!(result, Ok(_) | Err(RecoveryError::Sdk(_))),
            "A cut off request shouldn't look like a wrong code: {result:?}"
        );

        if !homeserver.state().was_cut {
            assert_matches!(result, Ok(Restored));
            break;
        }

        if restart {
            // A client might create a backup on its own when it starts.
            drop(device);
            homeserver.reconnect();
            device = homeserver.device("DEVICE", Some(directory.path()), true).await;
        } else {
            homeserver.reconnect();
        }

        assert_matches!(
            restore(&device, &code).await,
            Ok(Restored | BackupExists),
            "Trying again should work after being cut off at step {steps}"
        );

        let created = homeserver.writes().iter().filter(|write| *write == "POST backup").count();
        assert_eq!(created, 1, "There should be one backup after being cut off at step {steps}");
        homeserver.assert_backed_up(&[&old_message]);
        homeserver.assert_code_fits_backup(&device, &code).await;
        homeserver.assert_new_device_can_read(&code, &old_message).await;

        steps += 1;
    }

    assert!(steps > 8, "The connection should have been cut at every step, got {steps}");
}

#[async_test]
async fn test_cut_off_before_a_request() {
    cut_off_at_every_step(true, false, Cut::BeforeRequest).await;
    cut_off_at_every_step(false, false, Cut::BeforeRequest).await;
}

#[async_test]
async fn test_cut_off_before_a_response() {
    cut_off_at_every_step(true, false, Cut::BeforeResponse).await;
    cut_off_at_every_step(false, false, Cut::BeforeResponse).await;
}

#[async_test]
async fn test_cut_off_before_a_request_and_restarted() {
    cut_off_at_every_step(true, true, Cut::BeforeRequest).await;
    cut_off_at_every_step(false, true, Cut::BeforeRequest).await;
}

#[async_test]
async fn test_cut_off_before_a_response_and_restarted() {
    cut_off_at_every_step(true, true, Cut::BeforeResponse).await;
    cut_off_at_every_step(false, true, Cut::BeforeResponse).await;
}

/// Two devices that both learn that there is no backup, before either of them
/// creates one.
async fn two_devices_at_once(stored_key: bool) {
    let homeserver = Homeserver::new().await;
    let first = homeserver.device("FIRST", None, false).await;
    let (code, first_message) = set_up_recovery(&homeserver, &first).await;
    let second = homeserver.device("SECOND", None, false).await;
    let second_message = OldMessage::received_by(&second).await;

    homeserver.lose_backups();
    if !stored_key {
        forget_stored_key(&homeserver);
    }

    {
        let mut state = homeserver.state();
        state.created_by.clear();
        state.blind_until_created = 1;
    }

    let (first_result, second_result) =
        tokio::join!(restore(&first, &code), restore(&second, &code));

    assert_matches!(first_result, Ok(Restored));
    assert_matches!(second_result, Ok(Restored));
    assert_eq!(homeserver.state().backups.len(), 2, "Both devices should have created a backup");

    homeserver.state().blind_until_created = 0;
    homeserver.assert_backed_up(&[&first_message, &second_message]);
    homeserver.assert_code_fits_backup(&first, &code).await;
    homeserver.assert_new_device_can_read(&code, &first_message).await;
    homeserver.assert_new_device_can_read(&code, &second_message).await;
}

#[async_test]
async fn test_two_devices_at_once() {
    two_devices_at_once(true).await;
}

#[async_test]
async fn test_two_devices_at_once_without_a_stored_key() {
    two_devices_at_once(false).await;
}

/// A device stores the key because it saw neither a key nor a backup, not even
/// right before storing it, but another device finished in the meantime.
#[async_test]
async fn test_a_key_stored_too_late_still_fits() {
    let homeserver = Homeserver::new().await;
    let first = homeserver.device("FIRST", None, false).await;
    let (code, message) = set_up_recovery(&homeserver, &first).await;
    let second = homeserver.device("SECOND", None, false).await;

    homeserver.lose_backups();
    forget_stored_key(&homeserver);

    assert_matches!(restore(&first, &code).await, Ok(Restored));

    {
        let mut state = homeserver.state();
        state.writes.clear();
        state.hide_key = 2;
        state.hide_next_backup = true;
    }

    assert_matches!(restore(&second, &code).await, Ok(BackupExists));

    // The second device replaced the key that the first one stored.
    assert_eq!(homeserver.writes(), ["PUT m.megolm_backup.v1"]);
    homeserver.assert_code_fits_backup(&second, &code).await;
    homeserver.assert_new_device_can_read(&code, &message).await;
}

/// Another device creates a backup with the same key while this device uploads
/// its room keys.
#[async_test]
async fn test_backup_is_replaced_during_the_upload() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, old_message) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();
    homeserver.state().replace_backup_on_upload = true;

    assert_matches!(restore(&device, &code).await, Ok(Restored));

    assert_eq!(homeserver.state().backups.len(), 2);
    homeserver.assert_backed_up(&[&old_message]);
    homeserver.assert_code_fits_backup(&device, &code).await;
}

/// The device creates a backup with another key on its own, after
/// `restore_missing_backup()` looked at its backup and before it uses it.
#[async_test]
async fn test_another_backup_of_the_same_device_is_noticed() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, old_message) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();

    let backup_seen = Arc::new(Mutex::new(false));
    {
        let backup_seen = backup_seen.clone();
        let mut state = homeserver.state();
        state.delay_next_backup = Duration::from_millis(500);
        state.after_backup = Some(Box::new(move |_| *backup_seen.lock().unwrap() = true));
    }

    let create = async {
        while !*backup_seen.lock().unwrap() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        device.encryption().backups().create().await.unwrap();
    };
    let both = async { tokio::join!(restore(&device, &code), create) };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), both)
        .await
        .expect("The device should see its new backup");

    assert_matches!(result, Ok(Restored));
    assert_eq!(homeserver.state().backups.len(), 2);
    homeserver.assert_backed_up(&[&old_message]);
    homeserver.assert_code_fits_backup(&device, &code).await;
    homeserver.assert_new_device_can_read(&code, &old_message).await;
}

/// The device is still starting, and is about to create a backup on its own.
#[async_test]
async fn test_a_starting_device_creates_one_backup() {
    let homeserver = Homeserver::new().await;
    let first = homeserver.device("FIRST", None, false).await;
    let (code, _) = set_up_recovery(&homeserver, &first).await;

    homeserver.lose_backups();
    homeserver.state().delay_no_backup = Duration::from_millis(300);

    let requests = RequestConfig::new().disable_retry();
    let device = homeserver.starting_device("DEVICE", None, true, requests).await;
    let message = OldMessage::received_by(&device).await;

    assert_matches!(restore(&device, &code).await, Ok(BackupExists));

    assert_eq!(homeserver.state().backups.len(), 1);
    homeserver.assert_backed_up(&[&message]);
    homeserver.assert_code_fits_backup(&device, &code).await;
}

/// Another device creates a backup and stores its key, after the device saw
/// that there is neither and before it stores a key.
#[async_test]
async fn test_a_key_stored_by_another_device_is_kept() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, message) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();
    forget_stored_key(&homeserver);

    let hook = homeserver.backup_of_another_device(&code).await;
    homeserver.state().after_no_backup = Some(hook);

    assert_matches!(restore(&device, &code).await, Ok(BackupExists));

    assert!(homeserver.writes().is_empty());
    homeserver.assert_backed_up(&[&message]);
    homeserver.assert_code_fits_backup(&device, &code).await;
    homeserver.assert_new_device_can_read(&code, &message).await;
}

/// The same while the device is about to replace the stored key with the one of
/// its own backup.
#[async_test]
async fn test_a_key_stored_by_another_device_is_not_replaced() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, message) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();
    device.encryption().backups().create().await.unwrap();

    let hook = homeserver.backup_of_another_device(&code).await;
    homeserver.state().after_backup = Some(hook);

    assert_matches!(restore(&device, &code).await, Ok(BackupExists));

    assert!(!homeserver.writes().contains(&"PUT m.megolm_backup.v1".to_owned()));
    homeserver.assert_backed_up(&[&message]);
    homeserver.assert_code_fits_backup(&device, &code).await;
}

/// Another device replaces the stored key right after the device created a
/// backup with it. The device hasn't used the key before, so it has to remember
/// it.
#[async_test]
async fn test_the_key_of_the_created_backup_is_kept() {
    let homeserver = Homeserver::new().await;
    let first = homeserver.device("FIRST", None, false).await;
    let (code, _) = set_up_recovery(&homeserver, &first).await;
    let device = homeserver.device("DEVICE", None, false).await;
    let message = OldMessage::received_by(&device).await;

    homeserver.lose_backups();

    let hook = homeserver.backup_of_another_device(&code).await;
    homeserver.state().after_create = Some(Box::new(move |state| {
        // Only the key gets stored, the backup of the other device is older.
        hook(state);
        state.backups.pop();
    }));

    assert_matches!(restore(&device, &code).await, Ok(Restored));

    homeserver.assert_backed_up(&[&message]);
    homeserver.assert_code_fits_backup(&device, &code).await;
    homeserver.assert_new_device_can_read(&code, &message).await;
}

#[async_test]
async fn test_nothing_is_created_after_disabling_recovery() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, _) = set_up_recovery(&homeserver, &device).await;

    homeserver.state().allow_delete = true;
    device.encryption().recovery().disable().await.unwrap();
    {
        let mut state = homeserver.state();
        assert!(state.backups.is_empty());
        state.allow_delete = false;
        state.writes.clear();
    }

    assert_matches!(restore(&device, &code).await, Ok(BackupsDisabled));
    assert!(homeserver.writes().is_empty());
}

/// Without a MAC in the description of the code, every code seems to be right.
#[async_test]
async fn test_no_key_is_computed_from_a_code_that_can_not_be_checked() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();
    forget_stored_key(&homeserver);

    for (name, content) in &mut homeserver.state().account_data {
        if name.starts_with("m.secret_storage.key.") {
            content.as_object_mut().unwrap().remove("mac").unwrap();
        }
    }

    let wrong_code = SecretStorageKey::new().to_base58();
    assert_matches!(restore(&device, &wrong_code).await, Err(RecoveryError::SecretStorage(_)));
    assert!(homeserver.writes().is_empty());

    // The same if the device has the key of a backup.
    device.encryption().backups().create().await.unwrap();
    homeserver.state().writes.clear();

    assert_matches!(restore(&device, &wrong_code).await, Err(RecoveryError::SecretStorage(_)));
    assert!(homeserver.writes().is_empty());
}

/// The homeserver went back to an older copy of the same backup.
///
/// This needs a store on disk, the one in memory can't forget which room keys
/// are in a backup.
#[async_test]
async fn test_room_keys_missing_from_the_backup_are_uploaded_again() {
    let directory = tempdir().unwrap();
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", Some(directory.path()), false).await;
    let (code, message) = set_up_recovery(&homeserver, &device).await;

    homeserver.state().backups.last_mut().unwrap().keys.clear();

    assert_matches!(restore(&device, &code).await, Ok(BackupExists));
    homeserver.assert_backed_up(&[&message]);
}

/// A device that repeats requests on its own, like a real client.
async fn repeating_device(homeserver: &Homeserver, name: &str) -> Client {
    let client = homeserver.starting_device(name, None, false, RequestConfig::short_retry()).await;
    client.encryption().wait_for_e2ee_initialization_tasks().await;

    client
}

#[async_test]
async fn test_a_create_request_without_an_answer_is_not_repeated() {
    let homeserver = Homeserver::new().await;
    let device = repeating_device(&homeserver, "DEVICE").await;
    let (code, message) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();
    homeserver.state().lose_create_answers = 1;

    assert_matches!(restore(&device, &code).await, Err(RecoveryError::Sdk(_)));
    assert_matches!(restore(&device, &code).await, Ok(BackupExists));

    assert_eq!(homeserver.state().backups.len(), 1);
    homeserver.assert_backed_up(&[&message]);
    homeserver.assert_code_fits_backup(&device, &code).await;
    homeserver.assert_new_device_can_read(&code, &message).await;
}

/// The request to create a backup gets lost, and another device restores the
/// backup before the device could repeat it.
#[async_test]
async fn test_a_lost_create_request_is_not_repeated() {
    let homeserver = Homeserver::new().await;
    let other = homeserver.device("OTHER", None, false).await;
    let (code, other_message) = set_up_recovery(&homeserver, &other).await;
    let device = repeating_device(&homeserver, "DEVICE").await;
    let message = OldMessage::received_by(&device).await;

    let mut restored = homeserver.state().backups.pop().unwrap();
    homeserver.lose_backups();
    homeserver.state().lose_create_request = Some(Box::new(move |state| {
        restored.version = state.add_backup(restored.auth_data.clone());
        *state.backups.last_mut().unwrap() = restored;
    }));

    assert_matches!(restore(&device, &code).await, Err(RecoveryError::Sdk(_)));
    assert!(homeserver.writes().is_empty());
    homeserver.assert_backed_up(&[&other_message]);

    // Trying again adds the room keys of this device to the same backup.
    assert_matches!(restore(&device, &code).await, Ok(BackupExists));
    assert_eq!(homeserver.state().backups.len(), 1);
    homeserver.assert_backed_up(&[&other_message, &message]);
    homeserver.assert_new_device_can_read(&code, &other_message).await;
    homeserver.assert_new_device_can_read(&code, &message).await;
}

/// The request to store the key gets lost, and another device creates a backup
/// with another key before the device could repeat it.
#[async_test]
async fn test_a_lost_request_to_store_the_key_is_not_repeated() {
    let homeserver = Homeserver::new().await;
    let device = repeating_device(&homeserver, "DEVICE").await;
    let (code, message) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();
    forget_stored_key(&homeserver);

    let hook = homeserver.backup_of_another_device(&code).await;
    homeserver.state().lose_key_request = Some(hook);

    assert_matches!(restore(&device, &code).await, Err(RecoveryError::Sdk(_)));
    assert!(homeserver.writes().is_empty());
    homeserver.assert_code_fits_backup(&device, &code).await;

    assert_matches!(restore(&device, &code).await, Ok(BackupExists));
    homeserver.assert_backed_up(&[&message]);
    homeserver.assert_new_device_can_read(&code, &message).await;
}

/// `SecretStore::put_secret()` doesn't depend on what is stored, so it still
/// repeats its request.
#[async_test]
async fn test_put_secret_is_repeated() {
    let homeserver = Homeserver::new().await;
    let device = repeating_device(&homeserver, "DEVICE").await;
    let (code, _) = set_up_recovery(&homeserver, &device).await;

    homeserver.state().lose_key_request = Some(Box::new(|_| ()));

    let store = device.encryption().secret_storage().open_secret_store(&code).await.unwrap();
    store.put_secret(BACKUP_KEY, "a secret").await.unwrap();

    assert_eq!(stored_secret(&device, &code, BACKUP_KEY).await.as_deref(), Some("a secret"));
}

/// Another device switches backups off. It deleted the lost backup already, and
/// does the rest right after the device created a new one.
#[async_test]
async fn test_backups_get_switched_off_after_the_backup_was_created() {
    let homeserver = Homeserver::new().await;
    let device = homeserver.device("DEVICE", None, false).await;
    let (code, _) = set_up_recovery(&homeserver, &device).await;

    homeserver.lose_backups();
    homeserver.state().after_create = Some(Box::new(|state| {
        state.account_data.insert(KEY_BACKUP.to_owned(), json!({ "enabled": false }));
        state.account_data.insert(BACKUP_KEY.to_owned(), json!({ "encrypted": {} }));
    }));

    assert_matches!(restore(&device, &code).await, Ok(BackupsDisabled));

    // Neither the key nor room keys were uploaded.
    assert_eq!(homeserver.writes(), ["POST backup"]);
    assert!(homeserver.state().backups.last().unwrap().keys.is_empty());
}

/// Somebody else already waits for the device to start.
#[async_test]
async fn test_a_starting_device_creates_one_backup_with_two_waiting() {
    let homeserver = Homeserver::new().await;
    let first = homeserver.device("FIRST", None, false).await;
    let (code, _) = set_up_recovery(&homeserver, &first).await;

    homeserver.lose_backups();
    homeserver.state().delay_no_backup = Duration::from_millis(300);

    let requests = RequestConfig::new().disable_retry();
    let device = homeserver.starting_device("DEVICE", None, true, requests).await;
    let encryption = device.encryption();

    let (_, result) = tokio::join!(
        biased;
        encryption.wait_for_e2ee_initialization_tasks(),
        restore(&device, &code)
    );

    assert_matches!(result, Ok(BackupExists));
    assert_eq!(homeserver.state().backups.len(), 1);
    homeserver.assert_code_fits_backup(&device, &code).await;
}
